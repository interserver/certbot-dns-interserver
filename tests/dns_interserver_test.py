"""Tests for certbot_dns_interserver.dns_interserver (the certbot plugin layer).

The HTTP client is replaced by a mock everywhere; the API is never
contacted and no real credentials exist in this file.
"""

from __future__ import annotations

import os
from unittest import TestCase, main, mock

from certbot import errors
from certbot.plugins import dns_test_common
from certbot.plugins.dns_test_common import DOMAIN
from certbot.tests import util as test_util

from certbot_dns_interserver import api
from certbot_dns_interserver.api import DEFAULT_API_URL, InterserverClientError
from certbot_dns_interserver.dns_interserver import InterserverAuthenticator

API_KEY = "k" * 128
BAD_API_KEY = "s" * 40
# Well-formed scoped DNS token per the panel's grammar (not real: the
# plugin layer never opens a socket in these tests).
DNS_TOKEN = "isdt_a2b3c4d5_" + "A1b2C3d4" * 5
VALIDATION_NAME = "_acme-challenge." + DOMAIN
RECORD_KEY = "abcdefghijklmnop"
ZONE_ID = 7


class AuthenticatorTest(test_util.TempDirTestCase, dns_test_common.BaseAuthenticatorTest):
    def setUp(self) -> None:
        super().setUp()

        path = os.path.join(self.tempdir, "credentials.ini")
        dns_test_common.write({"dns_interserver_api_key": API_KEY}, path)

        self.config = mock.MagicMock(
            dns_interserver_credentials=path,
            dns_interserver_propagation_seconds=0,
        )
        self.auth = InterserverAuthenticator(self.config, "dns-interserver")

        # Swap the real client class for a shared mock instance so no
        # socket is ever opened.
        self.mock_client = mock.MagicMock()
        client_patch = mock.patch(
            "certbot_dns_interserver.dns_interserver.InterserverClient",
            return_value=self.mock_client,
        )
        client_patch.start()
        self.addCleanup(client_patch.stop)

    def test_description_is_customer_facing(self) -> None:
        self.assertIn("InterServer", self.auth.description)
        self.assertIn("TXT", self.auth.description)

    def test_challenge_record_ttl_is_short(self) -> None:
        # README documents 120s TTLs for challenge records.
        self.assertEqual(120, self.auth.ttl)

    @test_util.patch_display_util()
    def test_perform_creates_record_in_found_zone(self, _: mock.MagicMock) -> None:
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.mock_client.add_txt_record.return_value = RECORD_KEY

        responses = self.auth.perform([self.achall])

        self.mock_client.find_domain_id.assert_called_once_with(DOMAIN)
        self.mock_client.add_txt_record.assert_called_once_with(
            ZONE_ID, VALIDATION_NAME, self.achall.validation(self.achall.account_key), 120
        )
        self.assertEqual(1, len(responses))
        self.assertEqual(0, self.mock_client.txt_visible.call_count)  # wait of 0 seconds

    @test_util.patch_display_util()
    def test_client_constructed_with_default_url_and_key(self, _: mock.MagicMock) -> None:
        with mock.patch(
            "certbot_dns_interserver.dns_interserver.InterserverClient"
        ) as client_cls:
            auth = InterserverAuthenticator(self.config, "dns-interserver")
            auth._setup_credentials()
        client_cls.assert_called_once_with(api_url=DEFAULT_API_URL, credential=API_KEY)

    @test_util.patch_display_util()
    def test_client_constructed_with_token_credential(self, _: mock.MagicMock) -> None:
        path = os.path.join(self.tempdir, "token.ini")
        dns_test_common.write({"dns_interserver_api_key": DNS_TOKEN}, path)
        config = mock.MagicMock(
            dns_interserver_credentials=path, dns_interserver_propagation_seconds=0
        )
        with mock.patch(
            "certbot_dns_interserver.dns_interserver.InterserverClient"
        ) as client_cls:
            auth = InterserverAuthenticator(config, "dns-interserver")
            auth._setup_credentials()
        # Same option slot carries either credential kind.
        client_cls.assert_called_once_with(api_url=DEFAULT_API_URL, credential=DNS_TOKEN)

    @test_util.patch_display_util()
    def test_missing_api_key_is_reported_with_mapped_name(self, _: mock.MagicMock) -> None:
        path = os.path.join(self.tempdir, "empty.ini")
        dns_test_common.write({"dns_interserver_api_key": ""}, path)
        config = mock.MagicMock(
            dns_interserver_credentials=path, dns_interserver_propagation_seconds=0
        )
        auth = InterserverAuthenticator(config, "dns-interserver")
        with self.assertRaises(errors.PluginError) as ctx:
            auth.perform([self.achall])
        self.assertIn("dns_interserver_api_key", str(ctx.exception))

    @test_util.patch_display_util()
    def test_zone_not_found_is_plugin_error(self, _: mock.MagicMock) -> None:
        self.mock_client.find_domain_id.return_value = None
        with self.assertRaises(errors.PluginError) as ctx:
            self.auth.perform([self.achall])
        self.assertIn(DOMAIN, str(ctx.exception))
        # The failed run is still cleanable-safe:
        self.assertTrue(self.auth._attempt_cleanup)

    @test_util.patch_display_util()
    def test_api_error_becomes_plugin_error(self, _: mock.MagicMock) -> None:
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.mock_client.add_txt_record.side_effect = InterserverClientError("HTTP 401 nope", 401)
        with self.assertRaises(errors.PluginError):
            self.auth.perform([self.achall])

    @test_util.patch_display_util()
    def test_cleanup_removes_record_and_closes_session(self, _: mock.MagicMock) -> None:
        self.auth._setup_credentials()
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.auth._attempt_cleanup = True
        self.auth.cleanup([self.achall])
        self.mock_client.del_txt_record.assert_called_once_with(
            ZONE_ID, VALIDATION_NAME, self.achall.validation(self.achall.account_key)
        )
        self.mock_client.close.assert_called_once()
        self.assertIsNone(self.auth._client)

    @test_util.patch_display_util()
    def test_cleanup_swallows_api_failures(self, _: mock.MagicMock) -> None:
        self.auth._setup_credentials()
        self.auth._attempt_cleanup = True
        self.mock_client.find_domain_id.side_effect = InterserverClientError("HTTP 500", 500)
        self.auth.cleanup([self.achall])  # must not raise
        self.mock_client.close.assert_called_once()

    @test_util.patch_display_util()
    def test_cleanup_without_setup_is_noop(self, _: mock.MagicMock) -> None:
        self.auth._attempt_cleanup = True
        self.auth.cleanup([self.achall])  # no client ever existed
        self.mock_client.del_txt_record.assert_not_called()

    @test_util.patch_display_util()
    def test_cleanup_reuses_cached_zone_id(self, _: mock.MagicMock) -> None:
        """F3: a warm zone cache means cleanup does not re-list the account."""
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.mock_client.add_txt_record.return_value = RECORD_KEY
        self.auth.perform([self.achall])  # warms _zone_ids
        self.auth.cleanup([self.achall])
        self.assertEqual(1, self.mock_client.find_domain_id.call_count)

    # -- propagation waiting -------------------------------------------

    @test_util.patch_display_util()
    def test_wait_exits_early_when_records_visible(self, _: mock.MagicMock) -> None:
        self.config.dns_interserver_propagation_seconds = 30
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.mock_client.txt_visible.return_value = True
        with mock.patch("certbot_dns_interserver.dns_interserver.time.sleep") as fake_sleep, \
                mock.patch.object(api, "_system_resolver", return_value=mock.MagicMock()):
            self.auth.perform([self.achall])
        self.mock_client.txt_visible.assert_called_once()
        fake_sleep.assert_not_called()

    @test_util.patch_display_util()
    def test_wait_is_bounded_and_never_fails_on_invisibility(self, _: mock.MagicMock) -> None:
        self.config.dns_interserver_propagation_seconds = 30
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.mock_client.txt_visible.return_value = False
        clock = {"t": 1000.0}

        def fake_sleep(seconds):
            clock["t"] += seconds

        with mock.patch("certbot_dns_interserver.dns_interserver.time.sleep", side_effect=fake_sleep), \
                mock.patch("certbot_dns_interserver.dns_interserver.time.monotonic",
                           side_effect=lambda: clock["t"]), \
                mock.patch.object(api, "_system_resolver", return_value=mock.MagicMock()):
            responses = self.auth.perform([self.achall])  # no raise
        self.assertEqual(1, len(responses))
        self.assertLessEqual(clock["t"] - 1000.0, 32)  # bounded by the window + one poll

    @test_util.patch_display_util()
    def test_wait_falls_back_to_fixed_sleep_without_resolver(self, _: mock.MagicMock) -> None:
        self.config.dns_interserver_propagation_seconds = 30
        self.mock_client.find_domain_id.return_value = ZONE_ID
        with mock.patch("certbot_dns_interserver.dns_interserver.time.sleep") as fake_sleep, \
                mock.patch.object(api, "_system_resolver", return_value=None):
            self.auth.perform([self.achall])
        fake_sleep.assert_called_once_with(30)
        self.mock_client.txt_visible.assert_not_called()

    @test_util.patch_display_util()
    def test_wait_polls_real_resolver_until_visible(self, _: mock.MagicMock) -> None:
        """The polling path works UNPATCHED at the plugin layer.

        Unlike the other wait tests (which stub ``_system_resolver``), this
        one runs the real client code with the real factory, mocking only
        the dnspython boundary: two missing answers, then the TXT appears.
        Proves the early exit is genuinely wired, not inert.
        """
        import dns.resolver

        validation = self.achall.validation(self.achall.account_key)
        polls = {"n": 0}

        class _RData:
            def __init__(self, strings):
                self.strings = strings

        def fake_resolve(_resolver, qname, rdtype):
            polls["n"] += 1
            if polls["n"] < 3:
                raise dns.resolver.NoAnswer()
            return [_RData([validation.encode()])]

        client = api.InterserverClient(api_url="https://api.invalid/apiv2", credential=API_KEY)
        self.addCleanup(client.close)
        self.auth._client = client
        self.config.dns_interserver_propagation_seconds = 30
        clock = {"t": 0.0}

        def fake_sleep(seconds):
            clock["t"] += seconds

        with mock.patch.object(
            dns.resolver.Resolver, "resolve", autospec=True, side_effect=fake_resolve
        ), mock.patch(
            "certbot_dns_interserver.dns_interserver.time.sleep", side_effect=fake_sleep
        ), mock.patch(
            "certbot_dns_interserver.dns_interserver.time.monotonic",
            side_effect=lambda: clock["t"],
        ):
            self.auth._wait_for_propagation([(VALIDATION_NAME, validation)])
        self.assertEqual(3, polls["n"])  # two misses, then the hit that ends the wait
        self.assertLess(clock["t"], 30)  # early exit, not the full fixed window

    @test_util.patch_display_util()
    def test_records_visible_after_retries(self, _: mock.MagicMock) -> None:
        self.config.dns_interserver_propagation_seconds = 30
        self.mock_client.find_domain_id.return_value = ZONE_ID
        self.mock_client.txt_visible.side_effect = [False, False, True]
        clock = {"t": 0.0}

        def fake_sleep(seconds):
            clock["t"] += seconds

        with mock.patch("certbot_dns_interserver.dns_interserver.time.sleep", side_effect=fake_sleep), \
                mock.patch("certbot_dns_interserver.dns_interserver.time.monotonic",
                           side_effect=lambda: clock["t"]), \
                mock.patch.object(api, "_system_resolver", return_value=mock.MagicMock()):
            self.auth.perform([self.achall])
        self.assertEqual(3, self.mock_client.txt_visible.call_count)


class CredentialsValidationTest(TestCase):
    """Validator-level tests: no files, no HTTP."""

    def validate(self, **values):
        defaults = {"api-key": API_KEY, "api-url": None, "allow-insecure-http": None}
        # kwargs can't spell the dashed conf keys, so translate them.
        table = {**defaults, **{k.replace("_", "-"): v for k, v in values.items()}}
        credentials = mock.MagicMock(conf=lambda key: table.get(key))
        auth = InterserverAuthenticator(mock.MagicMock(), "dns-interserver")
        auth._validate_credentials(credentials)

    def test_clean_inputs_pass(self) -> None:
        self.validate(api_url="https://my.interserver.net/apiv2")

    def test_plain_http_rejected(self) -> None:
        with self.assertRaises(errors.PluginError):
            self.validate(api_url="http://api.example.com/apiv2")

    def test_plain_http_allowed_for_loopback(self) -> None:
        self.validate(api_url="http://localhost:8000/apiv2")
        self.validate(api_url="http://127.0.0.1:8000/apiv2")

    def test_plain_http_allowed_only_with_string_true(self) -> None:
        # configobj turns comma values into lists; a list must not opt out.
        self.validate(api_url="http://api.example.com/apiv2", allow_insecure_http="true")
        with self.assertRaises(errors.PluginError):
            self.validate(api_url="http://api.example.com/apiv2", allow_insecure_http=["true", "x"])

    def test_key_with_whitespace_rejected_without_echoing_value(self) -> None:
        for bad in (API_KEY + " ", " " + API_KEY, API_KEY + "\n", API_KEY[:60] + " " + API_KEY[60:]):
            with self.assertRaises(errors.PluginError) as ctx:
                self.validate(api_key=bad)
            self.assertNotIn(API_KEY, str(ctx.exception))

    def test_odd_key_shape_warns_but_passes(self) -> None:
        with self.assertLogs("certbot_dns_interserver.dns_interserver", level="WARNING"):
            self.validate(api_key=BAD_API_KEY)

    def test_well_formed_token_passes_without_warning(self) -> None:
        # Token lane: a valid scoped DNS token must not trigger the
        # account-key advisory warning (it is not shaped like a key).
        with self.assertNoLogs("certbot_dns_interserver.dns_interserver", level="WARNING"):
            self.validate(api_key=DNS_TOKEN)

    def test_malformed_token_rejected_before_api_contact(self) -> None:
        for bad in (
            "isdt_a2b3c4d5_" + ("A1b2C3d4" * 5)[:39],   # truncated secret
            "ISDT_a2b3c4d5_" + "A1b2C3d4" * 5,          # capitalised prefix
            "isdt_abcd0123_" + "A1b2C3d4" * 5,          # id chars outside [a-z2-7]
        ):
            with self.assertRaises(errors.PluginError) as ctx:
                self.validate(api_key=bad)
            message = str(ctx.exception)
            self.assertIn("dns_interserver_api_key", message)
            self.assertIn("malformed", message)
            self.assertNotIn(bad, message)              # value never echoed

    def test_token_with_whitespace_rejected(self) -> None:
        # The whitespace guard runs first for both credential lanes: an
        # embedded space or stray line break must fail here, not inside
        # requests (whose error would echo the value).
        for bad in (DNS_TOKEN + " ", " " + DNS_TOKEN, DNS_TOKEN + "\n"):
            with self.assertRaises(errors.PluginError) as ctx:
                self.validate(api_key=bad)
            self.assertNotIn(DNS_TOKEN, str(ctx.exception))

    def test_url_with_credentials_or_query_rejected(self) -> None:
        for bad in (
            "https://user:pass@api.invalid/apiv2",
            "https://api.invalid/apiv2?token=1",
            "https://api.invalid/apiv2#frag",
            "api.invalid/apiv2",
            "https://api.invalid/apiv2/dns",
        ):
            with self.assertRaises(errors.PluginError):
                self.validate(api_url=bad)

    def test_embedded_credentials_url_not_echoed(self) -> None:
        with self.assertRaises(errors.PluginError) as ctx:
            self.validate(api_url="https://user:hunter2@api.invalid/apiv2")
        self.assertNotIn("hunter2", str(ctx.exception))


if __name__ == "__main__":
    main()
