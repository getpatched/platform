import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from channel_draft import draft
from enrollment_proposal import render
from recipe_handoff import BASELINE_TOOLING, resolve
from verification import test_recipe_handoff as handoff


class Enrollment(unittest.TestCase):
    def setUp(self):
        self.item = json.loads((ROOT / "verification/enrollment/gpgme-focal.json").read_bytes())

    def test_only_one_new_target_in_private_channel_draft(self):
        data = render(self.item)
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "198b3b63fac9d1fed48e4a3f2162b9da8b7acd64f8c70d2b2b880c3bb4d85c7e")
        generated = json.loads(data)
        self.assertEqual(generated["packages"].pop("gpgme1.0"),
                         {"targets": {"ubuntu-focal-amd64": self.item["record"]}})
        self.assertEqual(generated, draft()[0])

    def test_serial_three_preserves_scope_and_status(self):
        trial = json.loads((ROOT / "verification/enrollment/gpgme-focal-serial3.json").read_bytes())
        self.assertEqual(trial, dict(self.item,
            record=dict(self.item["record"], packageVersion="1.13.1-7ubuntu2.2+getpatched3", releaseSerial=3),
            policySha256="0a7b9673be768e7dbb7568a6f545c64ebcb6ebe909c069ce65a9b96162371c44"))
        self.assertEqual(hashlib.sha256(render(trial)).hexdigest(), trial["policySha256"])

    def test_reject_replacement_drift_and_promotion(self):
        for update in (dict(source="poppler"), dict(target="unknown"), dict(policySha256="a"*64),
                       dict(record=dict(self.item["record"], packageVersion="2")),
                       dict(record=dict(self.item["record"], candidateStatus="development-verified-sponsor-flow-pending")),
                       dict(record=dict(self.item["record"], releaseAccess={}))):
            with self.subTest(fields=list(update)), self.assertRaises(ValueError):
                render(dict(self.item, **update))

    def test_handoff_requires_new_caller_and_matching_test_evidence(self):
        policy = json.loads(render(self.item))
        target = self.item["target"]
        sample = handoff.Handoff()
        sample.setUp()
        sample.run["repository"]["full_name"] = "getpatched/packaging-gpgme1.0"
        sample.run["head_branch"] = "getpatched/focal"
        sample.jobs[1]["name"] = f"package / Build and test ({target})"
        sample.artifact["name"] = f"package-build-inputs-{target}-2"
        url = handoff.URL.replace("packaging-poppler", "packaging-gpgme1.0")

        def api(endpoint):
            return sample.api(endpoint.replace("packaging-gpgme1.0", "packaging-poppler"))

        self.assertEqual(resolve(policy, url, target, api)["package"], "gpgme1.0")
        reviewed_step = sample.jobs[1]["steps"][1]["name"]
        sample.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({BASELINE_TOOLING})"
        with self.assertRaises(ValueError):
            resolve(policy, url, target, api)
        sample.jobs[1]["steps"][1]["name"] = reviewed_step
        sample.run["referenced_workflows"] = [dict(path=handoff.SHARED + BASELINE_TOOLING, sha=BASELINE_TOOLING)]
        with self.assertRaises(ValueError):
            resolve(policy, url, target, api)
        sample.jobs[1]["steps"][1]["name"] = f"Require upstream and installed test evidence ({BASELINE_TOOLING})"
        with self.assertRaises(ValueError):
            resolve(policy, url, target, api)
