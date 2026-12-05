"""Check the reviewable BZ-001 contract. These tests never run the application."""

from datetime import datetime
import json
from pathlib import Path
import re
import unittest
from uuid import UUID


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "eval/fixtures/hostinger-forwarder/BZ-001.json"


class FixtureContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(FIXTURE.read_text())
        cls.steps = {step["name"]: step for step in cls.data["steps"]}

    def test_sequence_and_offline_scope(self):
        self.assertEqual(self.data["id"], "BZ-001")
        self.assertEqual(self.data["version"], 1)
        self.assertIs(self.data["synthetic"], True)
        self.assertIs(self.data["ai_enabled"], False)
        self.assertIs(self.data["external_delivery"], False)
        self.assertIs(self.data["source"]["live_provider"], False)
        names = ["scope", "intake", "replay", "investigate", "record_removal",
                 "reject_weak_proof", "verify_removal", "handoff", "export",
                 "recurrence", "isolation"]
        self.assertEqual([(s["number"], s["name"]) for s in self.data["steps"]],
                         list(enumerate(names, 1)))

    def test_scope_and_identity(self):
        ids = self.data["ids"]
        self.assertEqual(len(ids), len({UUID(value) for value in ids.values()}))
        principal_org = {p["ref"]: p["organization"] for p in self.data["principals"]}
        asset_org = {a["ref"]: a["organization"] for a in self.data["assets"]}
        for asset in self.data["assets"]:
            self.assertIn(asset["ref"], ids)
            self.assertTrue(asset["value"].endswith(".test"))
        for grant in self.data["grants"]:
            self.assertEqual(principal_org[grant["principal"]], asset_org[grant["asset"]])
        self.assertEqual(principal_org["responder_a"], principal_org["responder_b"])
        self.assertNotEqual(principal_org["responder_a"], principal_org["control_responder"])

    def test_provenance_and_residual_impact(self):
        created = self.steps["intake"]
        self.assertEqual(created["input"]["surface"], "email_action_log")
        self.assertEqual(created["input"]["result"], "success")
        self.assertEqual(created["expect"]["authorization"], "unknown")
        self.assertIsNone(created["expect"]["accepted_owner"])
        self.assertEqual(self.steps["investigate"]["expect"]["actor_attribution"], "unknown")
        for name in ["intake", "investigate", "record_removal", "verify_removal", "export", "recurrence"]:
            self.assertEqual(self.steps[name]["expect"]["message_impact"], "unknown", name)
        self.assertEqual(self.steps["record_removal"]["expect"]["mitigation"], "reported_pending_verification")

    def test_checks_carry_evidence_and_reject_weak_inputs(self):
        created = self.steps["intake"]["input"]
        check = self.steps["verify_removal"]["input"]
        self.assertEqual(check["mailbox"], created["asset"])
        self.assertEqual(check["rule"], {k: created[k] for k in ["mailbox", "destination"]})
        self.assertEqual(check["surface"], "current_forwarding_configuration")
        self.assertEqual(check["result"], "absent")
        self.assertTrue(check["authorized"] and check["complete"] and check["evidence_ref"])
        self.assertGreater(check["snapshot_at"], self.steps["record_removal"]["input"]["action_at"])
        weak = self.steps["reject_weak_proof"]
        self.assertEqual(weak["expect"]["verified_absences"], 0)
        variants = {v["name"]: v for v in weak["input"]["variants"]}
        self.assertEqual(set(variants), {"timeout", "stale", "wrong_mailbox", "partial", "out_of_scope", "wrong_surface"})
        for variant in variants.values():
            self.assertNotEqual(check | variant["override"], check)
            self.assertIn(variant["outcome"], {"indeterminate", "unsupported", "permission_denied"})
        self.assertLess(variants["stale"]["override"]["snapshot_at"], self.steps["record_removal"]["input"]["action_at"])
        wrong = check | variants["wrong_mailbox"]["override"]
        self.assertNotEqual(wrong["mailbox"], created["asset"])
        self.assertTrue(any(g["principal"] == wrong["observer"] and g["asset"] == wrong["mailbox"]
                            and "view_evidence" in g["actions"] for g in self.data["grants"]))

    def test_handoff_and_export_contract(self):
        handoff = self.steps["handoff"]
        self.assertEqual(handoff["expect"]["owner_after_offer"], handoff["input"]["from"])
        self.assertEqual(handoff["expect"]["owner_after_acceptance"], handoff["input"]["to"])
        self.assertGreater(handoff["input"]["accepted_at"], handoff["input"]["offered_at"])
        export = self.steps["export"]["expect"]
        self.assertEqual(export["issued_download_after_revocation"], "denied")
        self.assertTrue(export["facts_agree"])
        self.assertEqual(set(export["executive_masks"]), {"mailbox", "destination", "login_ip"})

    def test_replay_and_recurrence_contract(self):
        created = self.steps["intake"]["input"]
        recurrence = self.steps["recurrence"]
        self.assertEqual(self.steps["replay"]["input"]["repeat_step"], 2)
        self.assertEqual(self.steps["replay"]["expect"]["business_events_added"], 0)
        self.assertEqual(recurrence["input"]["late_delivery"]["repeat_step"], 2)
        later = recurrence["input"]["new_creation"]
        self.assertNotEqual(created["event_key"], later["event_key"])
        self.assertEqual(created["asset"], later["asset"])
        self.assertEqual(created["destination"], later["destination"])
        self.assertGreater(later["event_at"], self.steps["verify_removal"]["input"]["snapshot_at"])
        self.assertEqual([recurrence["expect"][k] for k in
                          ["total_occurrences", "closed_occurrences", "active_occurrences"]], [2, 1, 1])
        self.assertEqual(self.steps["isolation"]["input"]["event_key"], created["event_key"])
        self.assertEqual(self.steps["isolation"]["expect"]["cross_tenant_link_sqlstate"], "23503")

    def test_source_instants(self):
        def visit(value):
            if isinstance(value, list):
                for item in value:
                    visit(item)
            if isinstance(value, dict):
                for key, item in value.items():
                    if key.endswith("_at"):
                        self.assertIsNotNone(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z", item))
                        datetime.fromisoformat(item.replace("Z", "+00:00"))
                    else:
                        visit(item)
        visit(self.data)


if __name__ == "__main__":
    unittest.main(verbosity=2)
