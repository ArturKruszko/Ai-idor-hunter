"""Regression tests. No model needed."""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import generate_dataset as gen  # noqa: E402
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
