"""DNS Authenticator for InterServer managed DNS.

Fulfills ACME dns-01 challenges by creating ``_acme-challenge`` TXT
records through the InterServer panel's public ``/apiv2`` DNS API and
removing them afterwards.

The credentials file is a simple INI file whose top-level keys are
namespaced after the plugin (``dns_interserver_api_key`` etc.); see
``README.md`` and ``examples/credentials.ini``. That one option holds
either credential the panel accepts: the account API key, or a scoped
DNS token (an ``isdt_...`` value minted on the panel's DNS API Tokens
page). The plugin picks the right auth header from the value itself.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from certbot import achallenges, errors
from certbot.display import util as display_util
from certbot.plugins import dns_common

from certbot_dns_interserver import api
from certbot_dns_interserver.api import InterserverClient, InterserverClientError

logger = logging.getLogger(__name__)

# The shape of a key minted by the panel today (128 alphanumerics). Used
# only for an advisory warning — a future key format must not be able to
# lock customers out of renewing, so mismatches never abort the run.
_API_KEY_SHAPE_RE = re.compile(r"^[0-9a-zA-Z]{128}$")

# Poll spacing while waiting for the new TXT records to become visible.
POLL_INTERVAL_SECONDS = 2.0


class InterserverAuthenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for InterServer.

    This Authenticator uses the InterServer DNS management API to fulfill
    a dns-01 challenge: it adds a TXT record for each challenge, waits
    (polling public DNS where possible) for propagation, and removes the
    records again during cleanup.
    """

    description = (
        "Obtain certificates using a DNS TXT record via the InterServer "
        "DNS API (if you host your domains with InterServer)."
    )
    ttl = 120  # short TTL so challenge records expire fast if cleanup fails

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._client: InterserverClient | None = None
        # domain (certificate name) -> zone id, cached by _find_zone during
        # perform(). cleanup() reuses a warm entry and only re-lists the
        # account when the cache is cold (self-healing after a perform
        # that failed before caching).
        self._zone_ids: dict[str, Any] = {}

    @classmethod
    def add_parser_arguments(
        cls, add: Callable[..., None], default_propagation_seconds: int = 30
    ) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add("credentials", help="InterServer credentials INI file.")

    def more_info(self) -> str:
        return (
            "This plugin configures a DNS TXT record to respond to a "
            "dns-01 challenge using the InterServer DNS management API."
        )

    # ------------------------------------------------------------------
    # credentials

    def _setup_credentials(self) -> None:
        credentials = self._configure_credentials(
            "credentials",
            "InterServer credentials INI file",
            {
                "api-key": (
                    "the API key from the Account Security page, or a "
                    "scoped DNS token from the DNS API Tokens page, of the "
                    "Interserver panel (dns_interserver_api_key)"
                )
            },
            self._validate_credentials,
        )
        api_url = credentials.conf("api-url") or api.DEFAULT_API_URL
        if self._client is not None:  # e.g. a re-run within one process
            self._client.close()
        self._client = InterserverClient(api_url=api_url, credential=credentials.conf("api-key"))

    def _validate_credentials(self, credentials: dns_common.CredentialsConfiguration) -> None:
        api_url = credentials.conf("api-url")
        if api_url:
            self._validate_api_url(api_url, lambda: credentials.conf("allow-insecure-http"))
        credential = credentials.conf("api-key")
        if credential:
            self._validate_credential(credential)

    @staticmethod
    def _validate_credential(credential: str) -> None:
        # requests refuses a header value with leading whitespace or CR/LF
        # by raising an error that echoes the full value, which would leak
        # the credential into the terminal and certbot's log. Reject it
        # here, without echoing it. Any internal whitespace would break
        # header serialization too, and trailing whitespace would pass
        # requests but silently fail authentication.
        if credential != credential.strip() or re.search(r"\s", credential):
            raise errors.PluginError(
                "The InterServer credential must not contain whitespace or "
                "line breaks (check dns_interserver_api_key in the "
                "credentials file)"
            )
        if api.credential_looks_like_dns_token(credential):
            # Token lane: a malformed scoped DNS token is a copy error,
            # and sending it would only produce a generic 401 that points
            # at the wrong page. Refuse at config time instead, before any
            # HTTP is fired — a typo'd token must never masquerade as an
            # account key (the mirror of the panel's own format guard).
            if not api.scoped_dns_token_is_well_formed(credential):
                raise errors.PluginError(
                    "The value in dns_interserver_api_key looks like a "
                    "scoped DNS token but is malformed: "
                    + api.SCOPED_TOKEN_FORMAT_ERROR
                    + " The token is shown once when it is created; copy it "
                    "in full, without spaces or quotes. No API request was "
                    "sent."
                )
            return
        if not _API_KEY_SHAPE_RE.match(credential):
            # Advisory only: keys minted today are 128 alphanumerics; if
            # the format ever changes, authentication problems surface
            # clearly at the API (HTTP 401) instead of here.
            logger.warning(
                "The InterServer API key does not look like a current panel "
                "key (expected 128 letters and digits). Continuing anyway; "
                "if requests fail, regenerate the key in Account Security."
            )

    @staticmethod
    def _validate_api_url(
        api_url: str, allow_insecure_http: Callable[[], Any] = lambda: None
    ) -> None:
        # Any '@' may mark embedded credentials (even in a URL too malformed
        # to parse), so such a URL is never echoed back.
        shown = "<hidden, contains '@'>" if "@" in api_url else api_url
        try:
            parsed = urlparse(api_url)
        except ValueError:
            raise errors.PluginError(
                f"InterServer API URL is malformed (got: {shown})"
            ) from None
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise errors.PluginError(
                f"InterServer API URL must start with https:// (got: {shown})"
            )
        # The URL is echoed in error messages and logs, so embedded
        # credentials would leak there; refuse without echoing it.
        if parsed.username is not None or parsed.password is not None:
            raise errors.PluginError(
                "InterServer API URL must not contain a username or password "
                "(check dns_interserver_api_url in the credentials file)"
            )
        # The client appends /dns/... to this base, so a query string or
        # fragment would corrupt every request URL it builds.
        if parsed.query or parsed.fragment:
            raise errors.PluginError(
                "InterServer API URL must not contain a query string or "
                f"fragment (got: {shown})"
            )
        # A pasted endpoint (rather than the base) would silently 404 on
        # every call, because the client appends its own paths.
        path = parsed.path.rstrip("/")
        if path.endswith(("/dns", "/apiv2/dns")):
            raise errors.PluginError(
                f"InterServer API URL must be the API base "
                f"(https://my.interserver.net/apiv2), not a specific "
                f"endpoint (got: {shown})"
            )
        if parsed.scheme == "http" and not InterserverAuthenticator._is_loopback(parsed.hostname):
            # Read lazily: only a remote plain-HTTP URL needs the opt-out
            # key. configobj turns a value with a comma into a list, which
            # never opts out.
            opt_out = allow_insecure_http()
            if not isinstance(opt_out, str) or opt_out.strip().lower() not in ("true", "yes", "1"):
                raise errors.PluginError(
                    "The InterServer API URL uses plain HTTP, so the API key "
                    "would be sent unencrypted. Use https:// for "
                    "dns_interserver_api_url, or set "
                    "dns_interserver_allow_insecure_http = true in the "
                    "credentials file if the connection stays on a trusted "
                    "private network."
                )
            logger.warning(
                "InterServer API URL uses plain HTTP; the API key is sent "
                "unencrypted. Use https:// for dns_interserver_api_url."
            )

    @staticmethod
    def _is_loopback(hostname: str | None) -> bool:
        if not hostname:
            return False
        hostname = hostname.rstrip(".")
        if hostname.lower() == "localhost":
            return True
        try:
            return ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            return False

    # ------------------------------------------------------------------
    # challenge lifecycle

    def _get_client(self) -> InterserverClient:
        if self._client is None:
            raise errors.PluginError(
                "InterServer credentials are not configured yet; this plugin "
                "sets them up at the start of a challenge run."
            )
        return self._client

    def _find_zone(self, domain: str) -> Any:
        """Zone id for ``domain``, with a customer-readable failure."""
        cached = self._zone_ids.get(domain)
        if cached is not None:
            return cached
        try:
            domain_id = self._get_client().find_domain_id(domain)
        except InterserverClientError as e:
            raise errors.PluginError(
                f"Error looking up the DNS zone for {domain}: {e}"
            ) from e
        if domain_id is None:
            raise errors.PluginError(
                f"Unable to find a DNS zone for {domain} on this InterServer "
                "account. The domain must be registered in your Interserver "
                "DNS zone list (the credential authenticates the account, "
                "and a scoped DNS token only sees the zones granted to it, "
                "so zones outside either are not visible)."
            )
        self._zone_ids[domain] = domain_id
        return domain_id

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        domain_id = self._find_zone(domain)
        try:
            self._get_client().add_txt_record(
                domain_id, validation_name, validation, self.ttl
            )
        except InterserverClientError as e:
            raise errors.PluginError(
                f"Error adding the _acme-challenge TXT record for {domain}: {e}"
            ) from e
        logger.info("Created TXT record %s in zone id %s", validation_name, domain_id)

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        client = self._client
        if client is None:
            # Credentials never got set up (perform() failed before that):
            # nothing was created, so there is nothing to remove.
            return
        try:
            domain_id = self._zone_ids.get(domain)
            if domain_id is None:
                # Cold cache (perform failed before caching the zone):
                # re-list so cleanup can still find and remove the record.
                domain_id = client.find_domain_id(domain)
            if domain_id is None:
                logger.warning(
                    "Could not find the DNS zone for %s during cleanup; "
                    "skipping record removal.", domain
                )
                return
            # del_txt_record is best-effort: every failure inside it is a
            # warning, and a record that is already gone counts as success.
            client.del_txt_record(domain_id, validation_name, validation)
        except InterserverClientError as e:
            logger.warning("Error during TXT record cleanup for %s: %s", validation_name, e)

    def perform(self, achalls: list[achallenges.AnnotatedChallenge]) -> list[Any]:
        """Add every challenge's TXT record, then wait for propagation.

        Like certbot's DNS plugin base class this blocks until the ACME
        server can reasonably see the records, but instead of a blind
        fixed sleep it polls this machine's resolver and continues as
        soon as all expected TXT values are visible. ``--dns-interserver-
        propagation-seconds`` remains the upper bound of the wait, and
        the run never fails merely because polling could not confirm
        visibility.
        """
        self._setup_credentials()

        self._attempt_cleanup = True

        responses = []
        pending: list[tuple[str, str]] = []
        for achall in achalls:
            domain = achall.identifier.value
            validation_domain_name = achall.validation_domain_name(domain)
            validation = achall.validation(achall.account_key)

            self._perform(domain, validation_domain_name, validation)
            pending.append((validation_domain_name, validation))
            responses.append(achall.response(achall.account_key))

        self._wait_for_propagation(pending)
        return responses

    def _wait_for_propagation(self, pending: list[tuple[str, str]]) -> None:
        """Block up to the configured window, exiting early once visible."""
        seconds = self.conf("propagation-seconds") or 0
        if not pending or seconds <= 0:
            return
        client = self._get_client()
        resolver = api._system_resolver()
        if resolver is None:
            # No resolver machinery available (or it cannot start): fall
            # back to the base behaviour — one blind, generous sleep.
            display_util.notify(
                "Waiting %d seconds for DNS changes to propagate" % seconds
            )
            time.sleep(seconds)
            return
        display_util.notify(
            "Waiting up to %d seconds for DNS changes to propagate" % seconds
        )
        deadline = time.monotonic() + seconds
        while True:
            if all(client.txt_visible(name, content, resolver) for name, content in pending):
                logger.debug("All challenge TXT records visible; ending wait early")
                return
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                logger.warning(
                    "The new TXT records were not confirmed visible via this "
                    "machine's DNS resolver within %s seconds. Continuing "
                    "anyway; if verification fails, increase "
                    "--dns-interserver-propagation-seconds.", seconds
                )
                return
            time.sleep(min(POLL_INTERVAL_SECONDS, remaining))

    def cleanup(self, achalls: list[achallenges.AnnotatedChallenge]) -> None:
        try:
            super().cleanup(achalls)
        finally:
            # Cleanup is the last API interaction; close the session
            # instead of relying on __del__. A later call recreates the
            # client through _setup_credentials.
            self._zone_ids.clear()
            if self._client is not None:
                self._client.close()
                self._client = None
