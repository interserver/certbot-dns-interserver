"""HTTP client for the InterServer DNS management API.

All communication with the public ``/apiv2`` DNS endpoints is
encapsulated here; the certbot plugin layer (``dns_interserver``) only
knows about TXT records and challenge tokens.

Contract notes (as shipped by the panel):

* Authentication presents exactly ONE credential header per request.
  The account API key rides ``X-API-KEY`` (it identifies the account,
  so no username is sent); a scoped DNS token — one the panel minted as
  ``isdt_...`` for the DNS API only — rides ``X-DNS-TOKEN`` instead.
  The panel refuses a request that carries both headers with
  ``401 ambiguous_credentials``, so this client never sends both.
* Success replies carry the payload directly (an object, or a bare
  array for listings). Failure replies nest one object under
  ``"message"``: ``{"message": {"success": false, "text": "..."}}``.
* Records are addressed by a stable, server-computed 16-character
  base32 ``key`` returned by the API. Numeric record ids are renumbered
  by record writes and id-addressed mutations answer HTTP 410 — this
  client therefore only ever uses the key routes.
* TXT content is canonicalised server-side (a bare token is stored
  wrapped in double quotes), so record matching below compares TXT
  content in unquoted form, and the add flow trusts the ``key`` field
  echoed in the successful add reply.
"""

from __future__ import annotations

import contextlib
import logging
import re
from typing import Any
from urllib.parse import quote, urlparse

import requests

logger = logging.getLogger(__name__)

DEFAULT_API_URL = "https://my.interserver.net/apiv2"
API_TIMEOUT = 30  # seconds; keeps unattended renewals from hanging on a stalled API
MAX_ERROR_HINT_LENGTH = 200  # characters; API error text must not flood the terminal

# A quoted TXT string whose interior is properly escaped: any embedded
# double quote or backslash must be preceded by a backslash.
_QUOTED_TXT_RE = re.compile(r'"(?:[^"\\]|\\.)*"')

# ----------------------------------------------------------------------
# credential dispatch (mirror of the panel's credential lanes)
#
# The panel accepts two credential kinds and refuses a request that
# presents both (401 ambiguous_credentials), so the client puts its one
# configured credential on exactly one header. The token grammar below
# is the panel's own: 'isdt_' + an 8-character lower-case base32 id +
# '_' + a 40-character alphanumeric secret. It is structurally disjoint
# from the 128-alphanumeric account-key grammar (a token contains
# underscores, a key never does), so the prefix test can never steal a
# real key into the token lane.

API_KEY_HEADER = "X-API-KEY"
DNS_TOKEN_HEADER = "X-DNS-TOKEN"

DNS_TOKEN_PREFIX = "isdt_"

# Full-token shape guard; mirrors the panel's DnsTokenFormat grammar
# (written with Python's \A..\Z anchors instead of PHP's).
_SCOPED_DNS_TOKEN_RE = re.compile(r"\Aisdt_[a-z2-7]{8}_[A-Za-z0-9]{40}\Z")

SCOPED_TOKEN_FORMAT_ERROR = (
    "The value looks like a scoped DNS token but is malformed: expected "
    "isdt_ followed by an 8-character lower-case id segment and a "
    "40-character secret, exactly as shown once when the token was "
    "created (check for a typo or a truncated copy)."
)


def credential_looks_like_dns_token(credential: str) -> bool:
    """Whether the credential was meant as a scoped DNS token (token lane).

    Case-insensitive on purpose: an autocapitalised or case-mangled copy
    must still be recognised as a token attempt and reported as such,
    never fall through to the account-key lane and 401 cryptically.
    """
    return credential.lower().startswith(DNS_TOKEN_PREFIX)


def scoped_dns_token_is_well_formed(credential: str) -> bool:
    """Whether the credential matches the panel's scoped-token grammar."""
    return bool(_SCOPED_DNS_TOKEN_RE.match(credential))


class InterserverClientError(Exception):
    """A normalized API failure.

    Raised by :meth:`InterserverClient._request` for every non-success
    HTTP reply (redirects included). Carries the HTTP status (0 for
    connection-level failures) so cleanup paths can tolerate
    already-gone answers without parsing messages.
    """

    def __init__(self, message: str, status_code: int = 0) -> None:
        super().__init__(message)
        self.status_code = status_code


class InterserverClient:
    """Encapsulates all communication with the InterServer DNS API.

    The ``credential`` is whatever the credentials file supplied — an
    account API key, or a scoped DNS token (``isdt_`` value) — and
    :meth:`_credential_header` decides which auth header carries it.
    """

    def __init__(self, api_url: str = DEFAULT_API_URL, credential: str = "",
                 timeout: int = API_TIMEOUT) -> None:
        if not credential:
            raise ValueError("InterserverClient requires a credential")
        self.credential_header = self._credential_header(credential)
        self.api_url = api_url.rstrip("/")
        self.credential = credential
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            # Exactly one credential header: the panel answers a request
            # that presents both with 401 ambiguous_credentials, and this
            # client never lets that happen.
            self.credential_header: credential,
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
        # (domain_id, record_name_lc, content_unquoted) -> record key,
        # filled when the plugin adds a record so cleanup can delete by
        # the stable key without re-listing the zone.
        self._key_cache: dict[tuple[str, str, str], str] = {}

    def close(self) -> None:
        """Close the underlying HTTP session."""
        self.session.close()

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()

    # ------------------------------------------------------------------
    # plumbing

    @staticmethod
    def _credential_header(credential: str) -> str:
        """Decide which header the configured credential rides on.

        A scoped DNS token ('isdt_' prefix) rides X-DNS-TOKEN; anything
        else is treated as an account API key and rides X-API-KEY. A
        token-shaped-but-malformed value is refused here, at client
        construction, never after a wasted round trip — and never
        silently downgraded to the account-key lane.
        """
        if not credential_looks_like_dns_token(credential):
            return API_KEY_HEADER
        if not scoped_dns_token_is_well_formed(credential):
            raise ValueError(SCOPED_TOKEN_FORMAT_ERROR)
        return DNS_TOKEN_HEADER

    def _auth_hint(self) -> str:
        """Extra wording appended to a 401, per credential lane."""
        if self.credential_header == DNS_TOKEN_HEADER:
            return (" (is the DNS token correct, unexpired and not revoked? "
                    "Tokens are minted once on the panel's DNS API Tokens "
                    "page and are only valid for the DNS API)")
        return " (is the API key correct, from Account Security in the panel?)"

    def _endpoint(self, *segments: Any) -> str:
        """Build an API URL, percent-encoding each path segment."""
        path = "/".join(quote(str(segment), safe="") for segment in segments)
        return f"{self.api_url}/{path}"

    @staticmethod
    def _sanitize_server_text(text: str) -> str:
        """Neutralize server-supplied text before echoing it to the terminal.

        Strips control characters (newlines, ANSI escapes) a broken or
        hostile server could embed, and truncates so a huge value cannot
        flood the error message.
        """
        text = re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", text).strip()
        if len(text) > MAX_ERROR_HINT_LENGTH:
            text = text[:MAX_ERROR_HINT_LENGTH] + "..."
        return text

    @staticmethod
    def _error_hint(response: requests.Response) -> str:
        """Extract the ``message.text`` sentence from a failure envelope.

        The panel's JSON error bodies are ``{"message": {"success":
        false, "text": "..."}}``; anything not shaped like that (or not
        JSON at all) contributes no hint.
        """
        try:
            body = response.json()
        except ValueError:
            return ""
        if not isinstance(body, dict):
            return ""
        message = body.get("message")
        if isinstance(message, dict):
            text = message.get("text")
            if isinstance(text, str):
                return InterserverClient._sanitize_server_text(text)
        return ""

    def _request(self, method: str, url: str, **kwargs: Any) -> requests.Response:
        """Send an API request, translating every failure into InterserverClientError.

        Redirects are not followed: requests would replay a redirected
        POST as a GET, turning a failed record creation into a silent
        success. A bare 304 (the plugin never sends conditional headers)
        means a broken proxy in front of the API and is refused too.
        """
        try:
            response = self.session.request(
                method, url, timeout=self.timeout, allow_redirects=False, **kwargs
            )
        except requests.exceptions.RequestException as e:
            raise InterserverClientError(
                f"Error communicating with the InterServer API: {e}", status_code=0
            ) from e
        if response.status_code == 304:
            raise InterserverClientError(
                f"InterServer API returned an unexpected 304 Not Modified for "
                f"{method} {url}. This usually indicates a broken proxy or "
                "cache in front of the API.",
                status_code=304,
            )
        if 300 <= response.status_code < 400:
            location = self._sanitize_server_text(response.headers.get("Location", ""))
            raise InterserverClientError(
                f"InterServer API redirected {method} {url}"
                + (f" to {location}" if location else " (no Location header)")
                + ". Set the api_url credential to the final URL (e.g. use "
                "https:// directly).",
                status_code=response.status_code,
            )
        if response.status_code >= 400:
            hint = self._error_hint(response)
            status = response.status_code
            extra = ""
            if status == 401:
                extra = self._auth_hint()
            elif status == 403:
                extra = " (the account is locked, or this IP is not allowed; adjust it in Account Security)"
            elif status == 429:
                retry_after = self._sanitize_server_text(
                    response.headers.get("Retry-After", ""))
                extra = f" (rate limited; retry after {retry_after or 'a minute'})" if retry_after != "" else " (rate limited)"
            raise InterserverClientError(
                f"InterServer API error: HTTP {status}"
                + (f": {hint}" if hint else "")
                + extra,
                status_code=status,
            )
        return response

    def _get_json(self, url: str) -> Any:
        response = self._request("GET", url)
        try:
            return response.json()
        except ValueError as e:
            raise InterserverClientError(
                f"Unexpected (non-JSON) response from the InterServer API for {url}"
            ) from e

    # ------------------------------------------------------------------
    # DNS contract

    def list_domains(self) -> list[dict[str, Any]]:
        """Every DNS domain on the account (rows: id, name, content)."""
        data = self._get_json(self._endpoint("dns"))
        if not isinstance(data, list):
            raise InterserverClientError(
                "Unexpected response shape from the InterServer DNS listing"
            )
        return [row for row in data if isinstance(row, dict)]

    def find_domain_id(self, domain: str) -> str | int | None:
        """Match ``domain`` (the certificate name) to an account DNS zone.

        The API's listing is already scoped to the authenticated
        account, so a match is always the customer's own zone. Names
        compare case-insensitively, with or without a trailing dot.
        """
        rows = self.list_domains()
        for guess in _base_domain_guesses(domain):
            for row in rows:
                stored = row.get("name")
                row_id = row.get("id")
                if not isinstance(stored, str) or row_id is None:
                    continue
                if isinstance(row_id, bool) or not isinstance(row_id, (int, str)):
                    continue
                if _names_equal(stored, guess):
                    return row_id
        return None

    def list_records(self, domain_id: str | int) -> list[dict[str, Any]]:
        """All records of a zone; every row carries its server-computed ``key``."""
        data = self._get_json(self._endpoint("dns", domain_id))
        if not isinstance(data, list):
            raise InterserverClientError(
                "Unexpected response shape from the InterServer record listing"
            )
        return [row for row in data if isinstance(row, dict)]

    def find_txt_record_key(self, domain_id: str | int, record_name: str,
                            record_content: str) -> str | None:
        """The stable key of the zone's TXT row matching name+content, if any."""
        for row in self.list_records(domain_id):
            if row.get("type") != "TXT":
                continue
            stored_name = row.get("name")
            stored_content = row.get("content")
            key = row.get("key")
            if not isinstance(stored_name, str) or not isinstance(stored_content, str):
                continue
            if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
                continue
            if not _names_equal(stored_name, record_name):
                continue
            if _unquote_txt(stored_content) == _unquote_txt(record_content):
                return key
        return None

    def add_txt_record(self, domain_id: str | int, record_name: str,
                       record_content: str, record_ttl: int) -> str:
        """Create the TXT record (idempotent) and return its stable key.

        An identical record already in the zone (from a concurrent
        attempt or an earlier run that could not clean up) is reused
        rather than re-posted: the API refuses exact duplicates. A
        refused create is likewise retried as a lookup before raising,
        so a race with another writer still yields a usable key — and
        the match never depends on the wording (or translation) of the
        API's error sentence.
        """
        existing = self.find_txt_record_key(domain_id, record_name, record_content)
        if existing is not None:
            logger.debug("TXT record already exists, reusing its key")
            self._remember(domain_id, record_name, record_content, existing)
            return existing
        payload = {
            "name": record_name,
            "type": "TXT",
            "content": record_content,
            "ttl": str(record_ttl),
            "prio": "0",
        }
        try:
            created = self._request_json("POST", self._endpoint("dns", domain_id), json=payload)
        except InterserverClientError as e:
            raced = self.find_txt_record_key(domain_id, record_name, record_content)
            if raced is not None:
                logger.debug("Create refused (%s) but the record is present; reusing it", e)
                self._remember(domain_id, record_name, record_content, raced)
                return raced
            raise
        key = created.get("key") if isinstance(created, dict) else None
        if not isinstance(key, str) or not _KEY_RE.fullmatch(key):
            # Defensive: the add reply is documented to echo the key. If a
            # server ever omits it, recover it from the fresh listing rather
            # than stranding the record un-cleanable.
            recovered = self.find_txt_record_key(domain_id, record_name, record_content)
            if recovered is None:
                raise InterserverClientError(
                    "The record was created but the API reply carried no record "
                    "key, and the new record could not be found by lookup."
                )
            key = recovered
        self._remember(domain_id, record_name, record_content, key)
        return key

    def delete_record_by_key(self, domain_id: str | int, key: str,
                             best_effort: bool = False) -> None:
        """DELETE ``/dns/{domain_id}/records/{key}``.

        A 404 means the record is already gone — during cleanup that is
        success, and on the raise path it is reported as such.
        ``best_effort`` swallows every failure with a warning (the
        certificate was still issued; leaving one stale TXT record is
        not worth failing the whole certbot run).
        """
        try:
            self._request("DELETE", self._endpoint("dns", domain_id, "records", key))
        except InterserverClientError as e:
            gone = e.status_code in (404, 410)
            if best_effort:
                logger.warning(
                    "Could not remove the _acme-challenge TXT record (%s); it is "
                    "harmless but you may delete it manually in the DNS zone.", e
                )
                return
            if gone:
                raise InterserverClientError(
                    "That record no longer exists in this zone.", status_code=e.status_code
                ) from e
            raise

    def del_txt_record(self, domain_id: str | int, record_name: str,
                       record_content: str) -> None:
        """Best-effort cleanup: find the record's key (cache, then zone
        listing) and delete it. Every failure is a warning, never a raise."""
        key = self._key_cache.pop(_cache_key(domain_id, record_name, record_content), None)
        if key is None:
            try:
                key = self.find_txt_record_key(domain_id, record_name, record_content)
            except InterserverClientError as e:
                logger.warning("Lookup during TXT cleanup failed: %s", e)
                return
        if key is None:
            logger.debug("TXT record not found during cleanup; nothing to delete")
            return
        self.delete_record_by_key(domain_id, key, best_effort=True)

    # ------------------------------------------------------------------
    # propagation visibility

    def txt_visible(self, validation_name: str, validation_content: str,
                    resolver: Any = None) -> bool:
        """Whether public DNS already serves the expected TXT value.

        Used to decide whether the configured propagation wait can be
        cut short; any resolver problem counts as 'not visible yet', so
        this can never report success on an assumption.
        """
        expected = _unquote_txt(validation_content)
        resolver = resolver if resolver is not None else _system_resolver()
        if resolver is None:  # no resolver machinery available — stay conservative
            return False
        try:
            answers = resolver.resolve(validation_name.rstrip("."), "TXT")
        except Exception:
            return False
        for rdata in answers:
            for chunk in rdata.strings:
                text = chunk.decode("utf-8", errors="replace") if isinstance(chunk, bytes) else str(chunk)
                if _unquote_txt(text) == expected:
                    return True
        return False

    # ------------------------------------------------------------------

    def _remember(self, domain_id: str | int, name: str, content: str, key: str) -> None:
        self._key_cache[_cache_key(domain_id, name, content)] = key

    def _request_json(self, method: str, url: str, **kwargs: Any) -> Any:
        response = self._request(method, url, **kwargs)
        try:
            return response.json()
        except ValueError as e:
            raise InterserverClientError(
                f"Unexpected (non-JSON) response from the InterServer API for {url}"
            ) from e


# ----------------------------------------------------------------------
# module-level helpers (shared by the plugin layer and the client)

_KEY_RE = re.compile(r"[a-z2-7]{16}")


def _cache_key(domain_id: str | int, name: str, content: str) -> tuple[str, str, str]:
    return (str(domain_id), name.rstrip(".").lower(), _unquote_txt(content))


def _names_equal(name_a: str, name_b: str) -> bool:
    """Compare DNS names case-insensitively, ignoring any trailing dot."""
    return name_a.rstrip(".").lower() == name_b.rstrip(".").lower()


def _quote_txt(content: str) -> str:
    if _QUOTED_TXT_RE.fullmatch(content):
        return content
    escaped = content.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _unquote_txt(content: str) -> str:
    """Undo TXT quoting/escaping so stored and submitted forms compare equal.

    The API stores a bare token wrapped in double quotes; the plugin
    submits the bare token. Identity is the unescaped text either way.
    """
    if _QUOTED_TXT_RE.fullmatch(content):
        return re.sub(r"\\(.)", r"\1", content[1:-1])
    return content


def _base_domain_guesses(domain: str) -> list[str]:
    """Candidate zone names for a host, longest suffix first.

    Mirrors the reference plugins' use of certbot's own guessing so
    zone matching behaves identically wherever certbot is installed;
    falls back to a local implementation (e.g. for pure unit contexts).
    """
    try:
        from certbot.plugins import dns_common
    except ImportError:
        pass
    else:
        return list(dns_common.base_domain_name_guesses(domain))
    guesses: list[str] = []
    labels = domain.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if len(candidate.split(".")) >= 2:
            guesses.append(candidate)
    return guesses


def _system_resolver() -> Any:
    try:
        # dnspython is a declared dependency of this package (it is NOT
        # provided by certbot itself). The guard documents the degraded
        # path, not a supported install: without dnspython the plugin
        # falls back to a fixed propagation sleep instead of crashing.
        import dns.resolver
    except ImportError:
        return None
    return dns.resolver.Resolver()
