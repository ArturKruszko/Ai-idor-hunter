"""Regression tests. No model needed."""
import base64
import json
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import generate_dataset as gen  # noqa: E402

import active  # noqa: E402
import capture  # noqa: E402
import h1_scope  # noqa: E402
import ratelimit  # noqa: E402
import scanner as s  # noqa: E402


def ex(side, url, body="{}", method="GET", post=None):
    req = {"method": method, "url": url, "headers": [], "queryString": []}
    if post is not None:
        req["postData"] = {"text": post}
    res = {"status": 200, "content": {"mimeType": "application/json", "text": body}}
    return s.build_exchange({"request": req, "response": res}, side)


class Pairing(unittest.TestCase):
    def test_exact_match_wins_over_route(self):
        groups = s.pair_exchanges([ex("A", "https://h/u/1"), ex("A", "https://h/u/2")],
                                  [ex("B", "https://h/u/2")])
        self.assertEqual([g.match for g in groups], ["single", "object"])

    def test_graphql_variables_separate_objects(self):
        def call(side, n):
            body = json.dumps({"operationName": "Get", "query": "q", "variables": {"id": n}})
            return ex(side, "https://h/graphql", method="POST", post=body)
        self.assertNotEqual(call("A", 1).object_key, call("A", 2).object_key)
        self.assertEqual(call("A", 1).object_key, call("B", 1).object_key)

    def test_words_are_not_ids(self):
        self.assertNotEqual(ex("A", "https://h/notification-settings").route_key,
                            ex("A", "https://h/organization-members").route_key)

    def test_relay_internal_pv_flags_do_not_split_identical_queries(self):
        # Two sessions/builds can carry *different* pv flag names (not just
        # different values of the same name) alongside the same real query -
        # without stripping them, route_key's key-name list differs and the
        # same logical endpoint splits into separate groups.
        a = ex("A", "https://h/graphql?doc_id=9&__relay_internal__pv__FooBarrelayprovider=true")
        b = ex("A", "https://h/graphql?doc_id=9&__relay_internal__pv__BazQuuxrelayprovider=false")
        self.assertEqual(a.route_key, b.route_key)
        self.assertEqual(a.object_key, b.object_key)


def form(side, url, body):
    req = {"method": "POST", "url": url, "headers": [], "queryString": [
        {"name": k, "value": v} for k, _, v in (p.partition("=") for p in url.partition("?")[2].split("&") if p)],
        "postData": {"mimeType": "application/x-www-form-urlencoded", "text": body}}
    res = {"status": 200, "content": {"mimeType": "application/json", "text": "{}"}}
    return s.build_exchange({"request": req, "response": res}, side)


class BigPrograms(unittest.TestCase):
    def test_meta_form_graphql(self):
        def call(side, actor, target, token):
            return form(side, "https://www.facebook.com/api/graphql/",
                        f"av={actor}&__req={token}&fb_dtsg={token}&fb_api_req_friendly_name=Q"
                        f"&variables=%7B%22id%22%3A%22{target}%22%7D&doc_id=9")
        a, b, other = call("A", 1111, 5, "x1"), call("B", 2222, 5, "y2"), call("B", 2222, 6, "y2")
        self.assertEqual(a.object_key, b.object_key)
        self.assertNotEqual(a.object_key, other.object_key)
        self.assertNotIn("x1", a.raw_request)
        self.assertIn('"id":"5"', a.raw_request)

    def test_google_batchexecute(self):
        def call(side, n):
            return form(side, f"https://x.google.com/u/{n}/_/a/data/batchexecute?rpcids=Ab1&_reqid={n}&f.sid={n}",
                        f"f.req=%5B7%5D&at=csrf{n}")
        self.assertEqual(call("A", 0).object_key, call("B", 1).object_key)

    def test_scope(self):
        s.SCOPE.add("example.com")
        try:
            self.assertIsNotNone(ex("A", "https://api.example.com/x"))
            self.assertIsNone(ex("A", "https://evilexample.com/x"))
        finally:
            s.SCOPE.clear()


class Denylist(unittest.TestCase):
    """DEFAULT_DENYLIST: dropped by default, overridable by an explicit --scope."""

    def tearDown(self):
        s.DENYLIST.clear()
        s.DENYLIST_HITS.clear()
        s.SCOPE.clear()

    def test_known_vendor_is_dropped_by_default(self):
        s.DENYLIST.update(s.DEFAULT_DENYLIST)
        self.assertIsNone(ex("A", "https://www.googletagmanager.com/gtag/js?id=1"))
        self.assertIsNone(ex("A", "https://dc.oracleinfinity.io/v4/account/1/client/id"))

    def test_denylist_counts_hits(self):
        s.DENYLIST.update(s.DEFAULT_DENYLIST)
        ex("A", "https://www.googletagmanager.com/gtag/js?id=1")
        ex("A", "https://www.googletagmanager.com/gtag/js?id=2")
        self.assertEqual(s.DENYLIST_HITS["www.googletagmanager.com"], 2)

    def test_explicit_scope_overrides_denylist(self):
        s.DENYLIST.update(s.DEFAULT_DENYLIST)
        s.SCOPE.add("googletagmanager.com")
        self.assertIsNotNone(ex("A", "https://www.googletagmanager.com/gtag/js?id=1"))

    def test_denylist_does_not_touch_the_actual_target(self):
        s.DENYLIST.update(s.DEFAULT_DENYLIST)
        self.assertIsNotNone(ex("A", "https://h/sys/Member/SendROTP"))

    def test_denylist_is_off_by_default_module_state(self):
        """Mirrors --no-denylist / unit tests that never call main(): an empty
        DENYLIST (the module default) must not block anything."""
        self.assertIsNotNone(ex("A", "https://www.googletagmanager.com/gtag/js?id=1"))


class NoiseFilter(unittest.TestCase):
    """DEFAULT_NOISE_PATHS: first-party telemetry paths, dropped by default -
    a host-based DENYLIST entry can't reach these since they live on the
    target's own domain."""

    def tearDown(self):
        s.NOISE_PATHS.clear()
        s.NOISE_HITS.clear()

    def test_known_telemetry_path_is_dropped_by_default(self):
        s.NOISE_PATHS.update(s.DEFAULT_NOISE_PATHS)
        self.assertIsNone(ex("A", "https://h/logging_client_events?x=1"))
        self.assertIsNone(ex("A", "https://h/ajax/bz?y=2"))

    def test_noise_filter_counts_hits(self):
        s.NOISE_PATHS.update(s.DEFAULT_NOISE_PATHS)
        ex("A", "https://h/logging_client_events?x=1")
        ex("A", "https://h/logging_client_events?x=2")
        self.assertEqual(s.NOISE_HITS["/logging_client_events"], 2)

    def test_does_not_touch_the_actual_target(self):
        s.NOISE_PATHS.update(s.DEFAULT_NOISE_PATHS)
        self.assertIsNotNone(ex("A", "https://h/sys/Member/SendROTP"))

    def test_noise_filter_is_off_by_default_module_state(self):
        self.assertIsNotNone(ex("A", "https://h/logging_client_events?x=1"))


class SelfIdGap(unittest.TestCase):
    """Byte-identical A/B payloads with no harvested self_ids prove reuse of a
    test payload, not cross-account access - see CHANGELOG for the VDP's
    OTP/profile-companion case this is modeled on."""

    def test_identical_payload_without_self_ids_is_flagged(self):
        a, b = ex("A", "https://h/sys/send-otp"), ex("B", "https://h/sys/send-otp")
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        self.assertTrue(any(note.startswith("no self-identifiers") for note in group.notes))
        self.assertLess(s.derived_confidence(group), 0.30)

    def test_note_absent_once_self_ids_are_known(self):
        a, b = ex("A", "https://h/sys/send-otp"), ex("B", "https://h/sys/send-otp")
        a.self_ids |= frozenset(["111"])
        b.self_ids |= frozenset(["222"])
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        self.assertFalse(any(note.startswith("no self-identifiers") for note in group.notes))

    def test_note_absent_when_payloads_actually_differ(self):
        a = form("A", "https://h/sys/send-otp", "identifier=111")
        b = form("B", "https://h/sys/send-otp", "identifier=222")
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        self.assertFalse(any(note.startswith("no self-identifiers") for note in group.notes))


class ListIndexOnly(unittest.TestCase):
    """A bracketed/array list position (items[0], RemoveAtIndex=0) on a
    single-account exchange is a position in the caller's own session-scoped
    list, not a foreign object id - see CHANGELOG for the profile-form
    finding this is modeled on."""

    def _single(self, body):
        exchange = form("A", "https://h/sys/profile/items", body)
        return s.Group([exchange], "single")

    def test_bracket_field_alone_is_flagged_and_discounted(self):
        group = self._single("OperationsMade=Add&RemoveAtIndex=0&CompanionList[0].FirstName=Test")
        s.compute_signals(group)
        self.assertTrue(any(note.startswith("the only client-controlled-looking field")
                            for note in group.notes))
        self.assertLess(s.derived_confidence(group), 0.45)

    def test_note_absent_when_a_real_path_id_is_also_present(self):
        exchange = form("A", "https://h/sys/profile/8842/items",
                        "RemoveAtIndex=0&CompanionList[0].FirstName=Test")
        group = s.Group([exchange], "single")
        s.compute_signals(group)
        self.assertFalse(any(note.startswith("the only client-controlled-looking field")
                             for note in group.notes))

    def test_note_absent_when_a_real_body_id_is_also_present(self):
        group = self._single("OperationsMade=Add&RemoveAtIndex=0"
                             "&CompanionList[0].FirstName=Test&CompanionId=8842")
        s.compute_signals(group)
        self.assertFalse(any(note.startswith("the only client-controlled-looking field")
                             for note in group.notes))

    def test_note_absent_without_bracket_syntax(self):
        group = self._single("OperationsMade=Add&FirstName=Test")
        s.compute_signals(group)
        self.assertFalse(any(note.startswith("the only client-controlled-looking field")
                             for note in group.notes))

    def test_hpp_still_wins_over_bracket_note(self):
        exchange = form("A", "https://h/sys/profile/items?u=1&u=2",
                        "CompanionList[0].FirstName=Test")
        group = s.Group([exchange], "single")
        s.compute_signals(group)
        self.assertFalse(any(note.startswith("the only client-controlled-looking field")
                             for note in group.notes))
        self.assertTrue(any(note.startswith("duplicated parameter") for note in group.notes))


class Safety(unittest.TestCase):
    def test_report_redacts_pesel_only(self):
        self.assertEqual(s.redact("44051401359 12345678901"), "<PESEL> 12345678901")

    def test_report_redacts_email(self):
        self.assertEqual(s.redact("victim@example.com"), "v***@example.com")

    def test_secrets_are_masked(self):
        e = ex("A", "https://h/f?X-Amz-Signature=deadbeef", '{"access_token":"SECRET123"}')
        self.assertNotIn("deadbeef", e.endpoint)
        self.assertNotIn("SECRET123", e.raw_response)

    def test_verdict_is_not_guessed(self):
        self.assertEqual(s.parse_verdict("This is not HIGH.")[0], "UNKNOWN")


class Cap(unittest.TestCase):
    def _single(self, *notes):
        exchange = ex("A", "https://h/api/v1/users/1001")
        group = s.Group([exchange], "single", notes=list(notes))
        return group

    def test_cap_downgrades_unproven_high(self):
        risk, reason = s.cap_unproven_high("HIGH", self._single("single exchange, nothing to compare"))
        self.assertEqual(risk, "MEDIUM")
        self.assertIsNotNone(reason)

    def test_cap_keeps_proven_high(self):
        group = self._single("account B requested identifier(s) owned by A: 1001")
        risk, reason = s.cap_unproven_high("HIGH", group)
        self.assertEqual(risk, "HIGH")
        self.assertIsNone(reason)

    def test_cap_keeps_hpp_high(self):
        group = self._single("duplicated parameter 'user_id' carries 2 distinct values - "
                             "the backend picks one, the client picks which")
        risk, reason = s.cap_unproven_high("HIGH", group)
        self.assertEqual(risk, "HIGH")
        self.assertIsNone(reason)

    def test_cap_leaves_non_high_alone(self):
        self.assertEqual(s.cap_unproven_high("MEDIUM", self._single()), ("MEDIUM", None))


class ManualIds(unittest.TestCase):
    def test_id_a_id_b_supplied_manually(self):
        """Mirrors what main() does with --id-a/--id-b: OR the ids onto self_ids
        before pairing, for a target with no /me-style endpoint to harvest from."""
        a = ex("A", "https://h/api/v1/users/9001")
        b = ex("B", "https://h/api/v1/users/9001")
        a.self_ids |= frozenset(["9001"])
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        self.assertTrue(any(note.startswith("account B requested") for note in group.notes))

    def test_shared_ids_detected(self):
        self.assertEqual(s.shared_ids(["9001", "9002"], ["9002"]), ["9002"])
        self.assertEqual(s.shared_ids(["9001"], ["9002"]), [])


class JwtHarvest(unittest.TestCase):
    """A bearer/cookie JWT seeds self_ids without a /me endpoint (v0.4)."""

    @staticmethod
    def _token(claims):
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        return "eyJhbGciOiJIUzI1NiJ9." + payload + ".SignaturePartLongEnough"

    def test_jwt_identities_decodes_payload_only(self):
        token = self._token({"sub": "42", "email": "alice@juice-sh.op", "role": "x"})
        ids = s.jwt_identities([f"Bearer {token}"])
        self.assertIn("42", ids)
        self.assertIn("alice@juice-sh.op", ids)
        self.assertNotIn("x", ids)  # non-identity claim ignored

    def test_jwt_garbage_is_ignored(self):
        self.assertEqual(s.jwt_identities(["Bearer not.a.jwt"]), set())
        self.assertEqual(s.jwt_identities([""]), set())

    def test_build_exchange_harvests_jwt_from_authorization(self):
        token = self._token({"sub": "1", "email": "alice@juice-sh.op"})
        req = {"method": "GET", "url": "https://h/rest/basket/1", "queryString": [],
               "headers": [{"name": "Authorization", "value": f"Bearer {token}"}]}
        res = {"status": 200, "content": {"mimeType": "application/json", "text": "{}"}}
        exchange = s.build_exchange({"request": req, "response": res}, "A")
        self.assertIn("alice@juice-sh.op", exchange.self_ids)
        self.assertNotIn(token, exchange.raw_request)  # token still masked

    def test_harvest_keeps_jwt_ids(self):
        token = self._token({"sub": "7"})
        req = {"method": "GET", "url": "https://h/x", "queryString": [],
               "headers": [{"name": "Authorization", "value": f"Bearer {token}"}]}
        res = {"status": 200, "content": {"mimeType": "application/json", "text": "{}"}}
        exchange = s.build_exchange({"request": req, "response": res}, "A")
        s.harvest_self_ids([exchange])
        self.assertIn("7", exchange.self_ids)


class SelfEndpoints(unittest.TestCase):
    def test_whoami_and_userinfo_match(self):
        self.assertTrue(s.SELF_RE.search("GET https://h/rest/user/whoami"))
        self.assertTrue(s.SELF_RE.search("GET https://h/oauth/userinfo"))
        self.assertTrue(s.SELF_RE.search("GET https://h/api/me"))

    def test_plural_accounts_is_not_self(self):
        # /accounts/{id} is a foreign object, not the caller's own /account.
        self.assertFalse(s.SELF_RE.search("GET https://h/api/accounts/123"))
        self.assertFalse(s.SELF_RE.search("GET https://h/messages"))


class Backend(unittest.TestCase):
    """Pluggable LLM backend: Ollama (default) or OpenAI-compatible API (v0.4)."""

    def tearDown(self):
        s.PROVIDER = "ollama"

    def test_openai_parses_choices(self):
        fake = mock.Mock()
        fake.raise_for_status = lambda: None
        fake.json.return_value = {"choices": [{"message": {"content": "RISK: LOW\n"}}]}
        with mock.patch.object(s.requests, "post", return_value=fake) as post:
            out = s.call_model_api("https://api.x/v1", "k", "m", "sys", "prompt")
        self.assertEqual(out, "RISK: LOW")
        url = post.call_args.args[0] if post.call_args.args else post.call_args.kwargs["url"]
        self.assertTrue(url.endswith("/chat/completions"))

    def test_dispatch_routes_to_ollama_by_default(self):
        with mock.patch.object(s, "call_model_ollama", return_value="OK") as ol:
            self.assertEqual(s.call_model("http://x", "m", "p"), "OK")
        ol.assert_called_once()

    def test_dispatch_routes_to_api_when_openai(self):
        s.PROVIDER = "openai"
        with mock.patch.object(s, "call_model_api", return_value="OK") as api:
            self.assertEqual(s.call_model("http://x", "m", "p"), "OK")
        api.assert_called_once()

    def test_system_prompt_comes_from_modelfile(self):
        # The API backend must send the same instructions baked into the model.
        self.assertIn("bug bounty hunter specialised in access control", s.SYSTEM_PROMPT)
        self.assertIn("OUTPUT CONTRACT", s.SYSTEM_PROMPT)


class RateLimit(unittest.TestCase):
    def test_rate_must_be_positive(self):
        self.assertRaises(ValueError, ratelimit.RateLimiter, 0)
        self.assertRaises(ValueError, ratelimit.RateLimiter, -1)

    def test_spacing_is_enforced(self):
        limiter = ratelimit.RateLimiter(rate_per_sec=50, burst=1)
        start = time.monotonic()
        for _ in range(4):
            limiter.acquire("host")
        # 1 immediate + 3 spaced at 1/50s each = ~0.06s; allow timing slack.
        self.assertGreaterEqual(time.monotonic() - start, 0.03)

    def test_per_host_buckets_are_independent(self):
        limiter = ratelimit.RateLimiter(rate_per_sec=1, burst=1)
        start = time.monotonic()
        limiter.acquire("a")   # first token on each host is immediate
        limiter.acquire("b")
        self.assertLess(time.monotonic() - start, 0.5)


class ActiveConfirm(unittest.TestCase):
    def _resp(self, body):
        fake = mock.Mock()
        fake.raise_for_status = lambda: None
        fake.text = body
        fake.status_code = 200
        return fake

    def test_parse_header_args(self):
        self.assertEqual(active.parse_header_args(["Authorization: Bearer x"]),
                         {"Authorization": "Bearer x"})
        self.assertRaises(ValueError, active.parse_header_args, ["no-colon"])

    def test_confirm_returns_own_overlap(self):
        limiter = ratelimit.RateLimiter(1000)
        resp = self._resp('{"email":"alice@juice-sh.op"}')
        with mock.patch.object(active.requests, "get", return_value=resp):
            out = active.confirm_candidate("https://h/api/Users/1", {"Cookie": "t"},
                                           limiter, {"alice@juice-sh.op", "bob@juice-sh.op"})
        self.assertEqual(out["status"], 200)
        self.assertEqual(out["own_overlap"], ["alice@juice-sh.op"])

    def test_confirm_stops_on_third_party_pii(self):
        limiter = ratelimit.RateLimiter(1000)
        resp = self._resp('{"email":"stranger@victim.com"}')  # not one of our own accounts
        with mock.patch.object(active.requests, "get", return_value=resp):
            with self.assertRaises(active.ForeignDataStop):
                active.confirm_candidate("https://h/api/Users/9", {"Cookie": "t"},
                                         limiter, {"alice@juice-sh.op", "bob@juice-sh.op"})


class H1Scope(unittest.TestCase):
    def test_fetch_scope_parses_eligible_assets(self):
        page = mock.Mock()
        page.raise_for_status = lambda: None
        page.json.return_value = {
            "data": [
                {"attributes": {"eligible_for_submission": True, "asset_type": "URL",
                                "asset_identifier": "https://a.example.com"}},
                {"attributes": {"eligible_for_submission": True, "asset_type": "WILDCARD",
                                "asset_identifier": "*.example.com"}},
                {"attributes": {"eligible_for_submission": False, "asset_type": "URL",
                                "asset_identifier": "https://out.example.com"}},
                {"attributes": {"eligible_for_submission": True, "asset_type": "OTHER",
                                "asset_identifier": "com.example.app"}},
            ],
            "links": {"next": None},
        }
        with mock.patch.object(h1_scope.requests, "get", return_value=page):
            scope = h1_scope.fetch_scope("acme", "user", "token")
        self.assertIn("https://a.example.com", scope)
        self.assertIn("*.example.com", scope)
        self.assertNotIn("https://out.example.com", scope)  # ineligible dropped
        self.assertNotIn("com.example.app", scope)          # non-web asset dropped


class ReportGate(unittest.TestCase):
    def _analysis(self, notes, risk="HIGH", conf=0.8, text="IMPACT: x\nPOC: 1) y"):
        a = ex("A", "https://h/api/v1/users/1001")
        b = ex("B", "https://h/api/v1/users/1001")
        group = s.Group([a, b], "object", notes=list(notes))
        return s.Analysis(group=group, risk=risk, confidence=conf, text=text)

    def test_proven_high_is_reportable(self):
        ok, checks = s.reportability(
            self._analysis(["account B received data belonging to A: v@x.com"]))
        self.assertTrue(ok, [c for c in checks if not c[1]])

    def test_false_positive_marker_is_not_reportable(self):
        ok, _ = s.reportability(self._analysis(["no self-identifiers for either account"]))
        self.assertFalse(ok)

    def test_low_confidence_is_not_reportable(self):
        ok, _ = s.reportability(
            self._analysis(["account B received data belonging to A: v@x.com"], conf=0.3))
        self.assertFalse(ok)

    def test_missing_poc_is_not_reportable(self):
        ok, _ = s.reportability(
            self._analysis(["account B received data belonging to A: v@x.com"],
                           text="IMPACT: x (no poc line)"))
        self.assertFalse(ok)


class SharedResourceFP(unittest.TestCase):
    """A public/shared resource (app config, a public list) returns the same body
    to everyone; that identical copy must not be mistaken for cross-account access
    to A's private object. Models the Juice Shop
    /rest/admin/application-configuration false positive seen in live testing."""

    def test_identical_public_body_without_object_id_is_demoted(self):
        body = '{"email":"support@shop.example"}'
        a = ex("A", "https://h/rest/admin/application-configuration", body=body)
        b = ex("B", "https://h/rest/admin/application-configuration", body=body)
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        self.assertTrue(any(n.startswith("shared/public resource") for n in group.notes))
        self.assertFalse(any(n.startswith("account B received") for n in group.notes))

    def test_identical_body_with_object_id_is_still_proof(self):
        body = '{"email":"alice@shop.example"}'
        a = ex("A", "https://h/api/v1/users/1001", body=body)
        b = ex("B", "https://h/api/v1/users/1001", body=body)
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        self.assertTrue(any(n.startswith("account B received data belonging to A")
                            for n in group.notes))
        self.assertFalse(any(n.startswith("shared/public resource") for n in group.notes))

    def test_demoted_public_resource_is_not_reportable(self):
        body = '{"email":"support@shop.example"}'
        a = ex("A", "https://h/rest/admin/application-configuration", body=body)
        b = ex("B", "https://h/rest/admin/application-configuration", body=body)
        group = s.Group([a, b], "object")
        s.compute_signals(group)
        analysis = s.Analysis(group=group, risk="HIGH", confidence=0.8,
                              text="IMPACT: x\nPOC: 1) y")
        ok, _ = s.reportability(analysis)
        self.assertFalse(ok)


class CaptureHelpers(unittest.TestCase):
    """Pure helpers of the active capture module - testable without Playwright."""

    def test_is_replayable_skips_static_assets(self):
        self.assertTrue(capture._is_replayable("https://h/rest/basket/5"))
        self.assertTrue(capture._is_replayable("https://h/api/Users/3"))
        self.assertFalse(capture._is_replayable("https://h/main-es2015.js"))
        self.assertFalse(capture._is_replayable("https://h/styles.css"))

    def test_session_init_script_none_when_file_missing(self):
        self.assertIsNone(capture._session_init_script("/no/such/auth.state.json"))

    def test_session_init_script_restores_snapshot(self):
        import os
        import tempfile
        folder = tempfile.mkdtemp()
        auth = os.path.join(folder, "a.state.json")
        with open(auth + ".session.json", "w", encoding="utf-8") as fh:
            json.dump({"origin": "http://localhost:3000",
                       "sessionStorage": {"bid": "5"}}, fh)
        script = capture._session_init_script(auth)
        self.assertIsNotNone(script)
        assert script is not None  # for type-checkers
        self.assertIn("sessionStorage.setItem", script)
        self.assertIn("localhost:3000", script)
        self.assertIn("bid", script)


class Contract(unittest.TestCase):
    def test_dataset_matches_scanner(self):
        self.assertEqual(gen.INSTRUCTION, s.INSTRUCTION)
        self.assertEqual(gen.CONTRACT, s.OUTPUT_CONTRACT)

    def test_modelfile_matches_scanner(self):
        text = (Path(s.__file__).parent / "Modelfile").read_text(encoding="utf-8")
        self.assertIn(f"PARAMETER num_ctx {s.NUM_CTX}", text)
        self.assertIn(f"PARAMETER num_predict {s.NUM_PREDICT}", text)

    def test_modelfile_few_shots_match_prompt_shape(self):
        """Every few-shot's user turn must carry the real OUTPUT_CONTRACT block
        between the instruction and SIGNALS, mirroring scanner.build_prompt's
        actual shape - otherwise the model never sees, in-context, the format
        it gets at inference time."""
        text = (Path(s.__file__).parent / "Modelfile").read_text(encoding="utf-8")
        few_shots = text.count('MESSAGE user """')
        self.assertEqual(few_shots, 8)
        self.assertEqual(text.count(s.OUTPUT_CONTRACT), few_shots,
                         "OUTPUT_CONTRACT must appear once per few-shot, verbatim")

    def test_modelfile_token_budget(self):
        """system + few-shot history must leave real headroom in num_ctx for the
        actual query (instruction+contract+signals+exchanges) and num_predict."""
        import re
        text = (Path(s.__file__).parent / "Modelfile").read_text(encoding="utf-8")
        system = re.search(r'SYSTEM """(.*?)"""', text, re.S).group(1)
        messages = re.findall(r'MESSAGE (?:user|assistant) """(.*?)"""', text, re.S)
        history_chars = len(system) + sum(len(m) for m in messages)
        approx_tokens = history_chars / 4
        self.assertLess(approx_tokens, s.NUM_CTX - s.NUM_PREDICT - 1500,
                        "few-shot history is eating too much of num_ctx; "
                        "leave room for the real query and num_predict")


if __name__ == "__main__":
    unittest.main()
