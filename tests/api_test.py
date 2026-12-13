"""Tests for certbot_dns_interserver.api.

Every HTTP exchange is mocked with ``responses``; the live API is never
contacted (the base URL uses the reserved, unresolvable ``.invalid``
TLD) and no real credentials appear anywhere.
"""

from __future__ import annotations

from unittest import TestCase, main

import responses

from certbot_dns_interserver.api import (
    DEFAULT_API_URL,
    InterserverClient,
    InterserverClientError,
    _cache_key,
    _names_equal,
    _quote_txt,
    _system_resolver,
    _unquote_txt,
)

API_URL = "https://api.invalid/apiv2"
API_KEY = "k" * 128
# A well-formed scoped DNS token per the panel's grammar: isdt_ + 8 chars
# of [a-z2-7] + _ + 40 chars of [A-Za-z0-9]. Not a real credential — the
# .invalid base URL keeps every test off the network.
DNS_TOKEN = "isdt_a2b3c4d5_" + "A1b2C3d4" * 5
RECORD_KEY = "abcdefghijklmnop"  # a well-formed 16-char base32 record key
ZONE_ROWS = [{"id": 7, "name": "Example.com.", "content": "ns1.example.com."}]
TXT_ROW = {
    "id": 9,
    "name": "_acme-challenge.example.com",
    "type": "TXT",
    "content": '"dXNlcl9kaWdpdGFs"',  # stored form: quoted
    "prio": "0",
    "ttl": "120",
    "key": RECORD_KEY,
}
NAME = "_acme-challenge.example.com."
CONTENT = "dXNlcl9kaWdpdGFs"


def error_envelope(text: str) -> dict:
    """The panel's failure body shape."""
    return {"message": {"success": False, "text": text}}


class _ClientTest(TestCase):
    def make_client(self, credential: str = API_KEY) -> InterserverClient:
        client = InterserverClient(api_url=API_URL, credential=credential)
        self.addCleanup(client.close)
        return client


class RequestHygieneTest(_ClientTest):
    @responses.activate
    def test_auth_is_api_key_header_and_no_username(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", json=[])
        client.list_domains()
        request = responses.calls[0].request
        self.assertEqual(API_KEY, request.headers["X-API-KEY"])
        self.assertNotIn("X-DNS-TOKEN", request.headers)
        self.assertNotIn("username", request.url.lower())
        self.assertNotIn("user=", request.url.lower())

    @responses.activate
    def test_default_url_is_the_public_apiv2_base(self) -> None:
        client = InterserverClient(api_url=DEFAULT_API_URL, credential=API_KEY)
        self.assertEqual("https://my.interserver.net/apiv2", client.api_url)
        client.close()

    @responses.activate
    def test_redirect_is_refused_not_followed(self) -> None:
        client = self.make_client()
        responses.add(
            responses.GET, f"{API_URL}/dns", status=301, headers={"Location": "http://elsewhere"}
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.list_domains()
        self.assertIn("redirected", str(ctx.exception))
        self.assertEqual(301, ctx.exception.status_code)
        self.assertEqual(1, len(responses.calls))  # never followed

    @responses.activate
    def test_304_is_refused(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", status=304)
        with self.assertRaises(InterserverClientError) as ctx:
            client.list_domains()
        self.assertIn("304", str(ctx.exception))

    @responses.activate
    def test_401_hint_mentions_account_security(self) -> None:
        client = self.make_client()
        responses.add(
            responses.GET, f"{API_URL}/dns", json=error_envelope("Invalid API key"), status=401
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.list_domains()
        message = str(ctx.exception)
        self.assertIn("HTTP 401", message)
        self.assertIn("Invalid API key", message)
        self.assertIn("Account Security", message)

    @responses.activate
    def test_429_surfaces_retry_after(self) -> None:
        client = self.make_client()
        responses.add(
            responses.GET,
            f"{API_URL}/dns",
            json=error_envelope("Too many requests"),
            status=429,
            headers={"Retry-After": "30"},
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.list_domains()
        self.assertIn("retry after 30", str(ctx.exception))

    @responses.activate
    def test_server_text_is_sanitized_and_truncated(self) -> None:
        client = self.make_client()
        nasty = "boom\n\x1b[31m" + "x" * 500
        responses.add(
            responses.POST, f"{API_URL}/dns/7", json=error_envelope(nasty), status=400
        )
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])
        with self.assertRaises(InterserverClientError) as ctx:
            client.add_txt_record(7, NAME, CONTENT, 120)
        message = str(ctx.exception)
        self.assertNotIn("\n", message)
        self.assertNotIn("\x1b", message)
        self.assertIn("...", message)
        self.assertNotIn("x" * 201, message)

    @responses.activate
    def test_non_json_reply_is_an_error(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", body="<html>proxy says no</html>")
        with self.assertRaises(InterserverClientError) as ctx:
            client.list_domains()
        self.assertIn("non-JSON", str(ctx.exception))


class CredentialDispatchTest(_ClientTest):
    """The auth dispatch: one credential, one header, no silent downgrade."""

    @responses.activate
    def test_dns_token_rides_dns_token_header_only(self) -> None:
        client = self.make_client(DNS_TOKEN)
        responses.add(responses.GET, f"{API_URL}/dns", json=[])
        client.list_domains()
        request = responses.calls[0].request
        self.assertEqual(DNS_TOKEN, request.headers["X-DNS-TOKEN"])
        self.assertNotIn("X-API-KEY", request.headers)

    def test_token_credential_selects_token_header(self) -> None:
        client = self.make_client(DNS_TOKEN)
        self.assertEqual("X-DNS-TOKEN", client.credential_header)

    def test_key_credential_selects_api_key_header(self) -> None:
        client = self.make_client()
        self.assertEqual("X-API-KEY", client.credential_header)

    # A malformed token must fail at construction — the shape below is the
    # panel's grammar, and anything off it is a copy error we refuse on the
    # spot instead of burning an HTTP round trip (and never downgrade it
    # into the account-key lane).
    MALFORMED_TOKENS = (
        "isdt_a2b3c4d5_" + ("A1b2C3d4" * 5)[:39],       # 39-char secret (truncated copy)
        "isdt_a2b3c4d5_" + "A1b2C3d4" * 5 + "A",        # 41-char secret
        "isdt_" + "a2b3c4d" + "_" + "A1b2C3d4" * 5,     # 7-char id segment
        "isdt_a2b3c4d5",                                # secret segment missing
        "ISDT_a2b3c4d5_" + "A1b2C3d4" * 5,              # capitalised prefix
        "isdt_A2B3C4D5_" + "A1b2C3d4" * 5,              # id segment not lower-case
        "isdt_abcd0123_" + "A1b2C3d4" * 5,              # id chars outside [a-z2-7]
        "isdt_a2b3c4d5_" + "A1b2C3d-" * 4 + "A1b2C3d4",  # secret char not alnum
    )

    @responses.activate
    def test_malformed_token_rejected_before_any_http(self) -> None:
        responses.add(responses.GET, f"{API_URL}/dns", json=[])
        for bad in self.MALFORMED_TOKENS:
            with self.assertRaises(ValueError) as ctx:
                InterserverClient(api_url=API_URL, credential=bad)
            self.assertIn("malformed", str(ctx.exception))
            self.assertNotIn(bad, str(ctx.exception))  # value never echoed
        self.assertEqual(0, len(responses.calls))

    @responses.activate
    def test_401_hint_for_token_points_at_dns_tokens_page(self) -> None:
        client = self.make_client(DNS_TOKEN)
        responses.add(
            responses.GET, f"{API_URL}/dns",
            json=error_envelope("Invalid DNS token"), status=401,
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.list_domains()
        message = str(ctx.exception)
        self.assertIn("HTTP 401", message)
        self.assertIn("DNS API Tokens", message)
        self.assertNotIn("Account Security", message)
        self.assertNotIn(DNS_TOKEN, message)  # hint never echoes the token


class ZoneLookupTest(_ClientTest):
    @responses.activate
    def test_find_domain_id_case_and_dot_insensitive(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", json=ZONE_ROWS)
        self.assertEqual(7, client.find_domain_id("example.com"))

    @responses.activate
    def test_find_domain_id_guesses_parent_zone(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", json=ZONE_ROWS)
        self.assertEqual(7, client.find_domain_id("www.example.com"))

    @responses.activate
    def test_find_domain_id_lists_zone_once(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", json=ZONE_ROWS)
        client.find_domain_id("www.example.com")
        self.assertEqual(1, len(responses.calls))

    @responses.activate
    def test_find_domain_id_not_found(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns", json=[{"id": 1, "name": "other.com"}])
        self.assertIsNone(client.find_domain_id("example.com"))

    @responses.activate
    def test_malformed_rows_are_skipped(self) -> None:
        client = self.make_client()
        responses.add(
            responses.GET,
            f"{API_URL}/dns",
            json=[{"id": None, "name": "example.com"}, {"id": 7, "name": "example.com"}],
        )
        self.assertEqual(7, client.find_domain_id("example.com"))


class AddRecordTest(_ClientTest):
    @responses.activate
    def test_existing_record_is_reused_without_post(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[TXT_ROW])
        key = client.add_txt_record(7, NAME, CONTENT, 120)
        self.assertEqual(RECORD_KEY, key)
        self.assertEqual(1, len(responses.calls))  # lookup only

    @responses.activate
    def test_post_payload_shape_and_key_echo(self) -> None:
        import json

        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])
        responses.add(
            responses.POST,
            f"{API_URL}/dns/7",
            json={"success": True, "text": "Record added", "id": 9, "key": RECORD_KEY},
        )
        key = client.add_txt_record(7, NAME, CONTENT, 120)
        self.assertEqual(RECORD_KEY, key)
        post = responses.calls[1].request
        self.assertEqual(f"{API_URL}/dns/7", post.url)
        payload = json.loads(post.body)
        self.assertEqual("TXT", payload["type"])
        self.assertEqual(CONTENT, payload["content"])
        self.assertEqual("120", payload["ttl"])
        self.assertEqual("0", payload["prio"])
        self.assertEqual(NAME, payload["name"])

    @responses.activate
    def test_duplicate_refusal_resolves_by_relookup_not_wording(self) -> None:
        """A refused create (already-exists, in any language) falls back to lookup."""
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])  # pre-check: absent
        responses.add(
            responses.POST, f"{API_URL}/dns/7", json=error_envelope("Este registro ya existe."), status=400
        )
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[TXT_ROW])  # race winner visible
        key = client.add_txt_record(7, NAME, CONTENT, 120)
        self.assertEqual(RECORD_KEY, key)

    @responses.activate
    def test_refused_create_without_record_raises(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])
        responses.add(
            responses.POST, f"{API_URL}/dns/7", json=error_envelope("Type must be one of ..."), status=400
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.add_txt_record(7, NAME, "not-a-token", 120)
        self.assertEqual(400, ctx.exception.status_code)

    @responses.activate
    def test_missing_key_echo_recovers_via_lookup(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])
        responses.add(responses.POST, f"{API_URL}/dns/7", json={"success": True, "id": 9})
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[TXT_ROW])
        key = client.add_txt_record(7, NAME, CONTENT, 120)
        self.assertEqual(RECORD_KEY, key)

    @responses.activate
    def test_unusable_key_shapes_are_not_matched(self) -> None:
        client = self.make_client()
        bogus = dict(TXT_ROW, key="ZZZZnotavalidkey!!")
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[bogus])
        self.assertIsNone(client.find_txt_record_key(7, NAME, CONTENT))


class DeleteRecordTest(_ClientTest):
    @responses.activate
    def test_delete_by_key_url_and_success(self) -> None:
        client = self.make_client()
        responses.add(
            responses.DELETE,
            f"{API_URL}/dns/7/records/{RECORD_KEY}",
            json={"success": True, "text": "domain record deleted"},
        )
        client.delete_record_by_key(7, RECORD_KEY)
        self.assertEqual(f"{API_URL}/dns/7/records/{RECORD_KEY}", responses.calls[0].request.url)

    @responses.activate
    def test_404_is_reported_as_gone(self) -> None:
        client = self.make_client()
        responses.add(
            responses.DELETE,
            f"{API_URL}/dns/7/records/{RECORD_KEY}",
            json=error_envelope("That record no longer exists in this zone — reload the list"),
            status=404,
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.delete_record_by_key(7, RECORD_KEY)
        self.assertEqual(404, ctx.exception.status_code)
        self.assertIn("no longer exists", str(ctx.exception))

    @responses.activate
    def test_410_treated_as_gone(self) -> None:
        client = self.make_client()
        responses.add(
            responses.DELETE, f"{API_URL}/dns/7/records/{RECORD_KEY}",
            json=error_envelope("numeric record ids are retired"), status=410,
        )
        with self.assertRaises(InterserverClientError) as ctx:
            client.delete_record_by_key(7, RECORD_KEY)
        self.assertEqual(410, ctx.exception.status_code)

    @responses.activate
    def test_best_effort_never_raises(self) -> None:
        client = self.make_client()
        responses.add(
            responses.DELETE, f"{API_URL}/dns/7/records/{RECORD_KEY}",
            json=error_envelope("database on fire"), status=500,
        )
        client.delete_record_by_key(7, RECORD_KEY, best_effort=True)  # no raise

    @responses.activate
    def test_cleanup_uses_cached_key_without_relisting(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])
        responses.add(
            responses.POST, f"{API_URL}/dns/7",
            json={"success": True, "text": "Record added", "id": 9, "key": RECORD_KEY},
        )
        client.add_txt_record(7, NAME, CONTENT, 120)
        responses.add(
            responses.DELETE, f"{API_URL}/dns/7/records/{RECORD_KEY}",
            json={"success": True, "text": "domain record deleted"},
        )
        client.del_txt_record(7, NAME, CONTENT)
        # POST, pre-check GET, then DELETE only — no second listing.
        self.assertEqual(["GET", "POST", "DELETE"], [c.request.method for c in responses.calls])

    @responses.activate
    def test_cleanup_of_unknown_record_is_quiet(self) -> None:
        client = self.make_client()
        responses.add(responses.GET, f"{API_URL}/dns/7", json=[])
        client.del_txt_record(7, NAME, CONTENT)  # no DELETE performed
        self.assertEqual(1, len(responses.calls))

    @responses.activate
    def test_cleanup_swallows_api_failure(self) -> None:
        client = self.make_client()
        responses.add(
            responses.GET, f"{API_URL}/dns/7", json=error_envelope("nope"), status=500
        )
        client.del_txt_record(7, NAME, CONTENT)  # warning only, no raise


class PropagationVisibilityTest(_ClientTest):
    class _RData:
        def __init__(self, strings):
            self.strings = strings

    class _Resolver:
        def __init__(self, answers=None, raises=None):
            self._answers = answers or []
            self._raises = raises

        def resolve(self, name, rdtype):
            if self._raises:
                raise self._raises
            return self._answers

    def test_quoted_answer_matches_bare_content(self) -> None:
        client = self.make_client()
        resolver = self._Resolver(answers=[self._RData([b'"dXNlcl9kaWdpdGFs"'])])
        self.assertTrue(client.txt_visible(NAME, CONTENT, resolver=resolver))

    def test_mismatch_is_false(self) -> None:
        client = self.make_client()
        resolver = self._Resolver(answers=[self._RData([b"someone-elses-token"])])
        self.assertFalse(client.txt_visible(NAME, CONTENT, resolver=resolver))

    def test_resolver_errors_count_as_not_visible(self) -> None:
        client = self.make_client()
        resolver = self._Resolver(raises=ValueError("no nameservers"))
        self.assertFalse(client.txt_visible(NAME, CONTENT, resolver=resolver))


class HelperTest(TestCase):
    def test_system_resolver_is_available_after_install(self) -> None:
        """Load-bearing pin for the declared dnspython dependency.

        The advertised resolver polling only works when _system_resolver()
        hands out a real resolver; dnspython is a package dependency, so
        in a correct install this must never be None. (The degraded
        None-on-ImportError path exists only for broken environments and
        must not become the shipping default.)
        """
        self.assertIsNotNone(_system_resolver())

    def test_names_equal(self) -> None:
        self.assertTrue(_names_equal("Example.COM.", "example.com"))
        self.assertFalse(_names_equal("a.example.com", "example.com"))

    def test_txt_quote_roundtrip(self) -> None:
        self.assertEqual('"plain"', _quote_txt("plain"))
        self.assertEqual('"plain"', _quote_txt('"plain"'))
        self.assertEqual(CONTENT, _unquote_txt(_quote_txt(CONTENT)))
        self.assertEqual('a"b', _unquote_txt(_quote_txt('a"b')))

    def test_cache_key_normalizes(self) -> None:
        bare = _cache_key(7, "_acme-challenge.example.com.", '"tok"')
        quoted = _cache_key("7", "_ACME-CHALLENGE.example.com", "tok")
        self.assertEqual(bare, quoted)


if __name__ == "__main__":
    main()
