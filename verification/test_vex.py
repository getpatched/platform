"""Release, evidence and public statement contracts. No live signing required."""
import copy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))


class AssessmentTests(unittest.TestCase):
    def test_corrected_assessment_has_a_distinct_document_identity(self):
        from vex import document
        review = json.loads((ROOT / "verification/assessments/49081658157.json").read_bytes())
        profile = dict(distribution="Debian", release="bookworm")
        original = document(review, profile)
        self.assertEqual(original, document(review, profile))
        revised = document(dict(review, basis="Additional reviewed evidence"), profile)
        self.assertNotEqual(original["@id"], revised["@id"])

    def test_expired_statements_are_not_reissued(self):
        from datetime import date
        from vex import documents
        files = documents(today=date(2099, 1, 1))
        self.assertEqual(list(files), ["index.json"])
        self.assertEqual(json.loads(files["index.json"])["targets"], [])

    def test_source_and_package_evidence_drift_blocks_release(self):
        from assessment import additional_evidence
        source = {p: dict(allRecordIds=["old"], targetRecords={}) for p in ("before", "after")}
        installed = {"before": {("lib", "reviewed")}, "after": set()}
        additional_evidence(source, installed)
        source["after"]["allRecordIds"].append("new")
        with self.assertRaises(ValueError):
            additional_evidence(source, installed)
        source["after"]["allRecordIds"].pop()
        installed["after"].add(("lib", "new"))
        with self.assertRaises(ValueError):
            additional_evidence(source, installed)
        installed["after"].clear()
        source["after"]["targetRecords"] = {"CVE-2025-61144": ["old"]}
        with self.assertRaises(ValueError):
            additional_evidence(source, installed)

    def test_unpublished_successor_is_separate_from_wrong_public_bytes(self):
        from vex import public_index, documents
        import tempfile
        files = documents()
        release = dict(source="tiff", target="debian-bookworm-amd64", version="older")
        def fetch(url, dest, limit):
            dest.write_bytes(files.get(dest.name, json.dumps({"releases": [release]}).encode()))
        def api(path):
            self.assertNotEqual(release["version"], "older", "Unpublished candidate should not be queried")
            return dict(tag_name="getpatched/debian-bookworm-amd64/" + release["version"],
                        draft=False, immutable=True,
                        assets=[dict(name=f"{name}_{release['version']}_amd64.deb", digest="sha256:" + "0"*64)
                                for name in ("libtiff-tools", "libtiff6")])
        def audit():
            with tempfile.TemporaryDirectory() as work:
                return [i["problem"] for i in public_index(Path(work), fetch, api, verifier=lambda *_: None)
                        if i.get("problem")]
        self.assertEqual(audit(), ["coverage"])
        release["version"] = "4.5.0-6+deb12u5+getpatched1"
        self.assertEqual(audit(), ["assets"])

    def test_unclassified_residuals_cannot_rely_on_a_digest_alone(self):
        from assessment import review, encode
        import tempfile
        policy = json.loads((ROOT / "packages.json").read_bytes())
        name = "49081658157.json"
        doc = json.loads((ROOT / "verification/assessments" / name).read_bytes())
        with tempfile.TemporaryDirectory() as work:
            doc["unchangedOutsideScope"] = []
            (Path(work) / name).write_bytes(encode(doc))
            with self.assertRaises(ValueError):
                review(doc["observation"]["review"], policy, directory=Path(work))

    def test_scanner_policy_and_full_pair_inventory_must_still_match(self):
        from assessment import review, check_observation
        policy = json.loads((ROOT / "packages.json").read_bytes())
        doc = json.loads((ROOT / "verification/assessments/49081658157.json").read_bytes())
        obs = doc["observation"]
        for field in ("databaseReference", "databaseSha256", "image"):
            altered = copy.deepcopy(policy)
            altered["scanner"][field] += "x"
            with self.assertRaises(ValueError):
                review(obs["review"], altered)
        changed = dict(obs, inventorySha256={"before": "0"*64, "after": "0"*64})
        with self.assertRaises(ValueError):
            check_observation(doc, changed)
        self.assertEqual(set(obs["inventorySha256"]), {"before", "after"})

    def test_public_audit_requires_a_signed_subject_for_each_document(self):
        from vex import public_index, documents
        import tempfile
        files = documents()
        def fetch(url, dest, limit):
            dest.write_bytes(files.get(dest.name, b'{"releases":[]}'))
        def audit(path, bundle):
            if path.name == "49081658157.json":
                raise ValueError("Missing subject")
        with tempfile.TemporaryDirectory() as work:
            items = public_index(Path(work), fetch, None, verifier=audit)
        self.assertEqual([(i["run"], i["problem"]) for i in items if i.get("problem")],
                         [(49081658157, "signature")])

    def test_exact_review_is_required_for_release(self):
        from release_merge import readiness
        policy = json.loads((ROOT / "packages.json").read_bytes())
        proof = dict(package="tiff", target_id="debian-bookworm-amd64",
                     source_commit="ea3b6a4d6cd41f670d9326a528bfecfccf567237")
        receipt = readiness(policy, proof)
        self.assertRegex(receipt["assessmentSha256"], "^[a-f0-9]{64}$")
        with self.assertRaises(ValueError):
            readiness(policy, dict(proof, source_commit="0"*40))
        from datetime import date
        with self.assertRaisesRegex(ValueError, "renewed review"):
            readiness(policy, proof, today=date(2027, 3, 14))

    def test_build_rejects_changed_binaries_new_findings_and_missing_pairs(self):
        from assessment import check_observation
        doc = json.loads((ROOT / "verification/assessments/49081658157.json").read_bytes())
        check_observation(doc, doc["observation"])
        for field in ("after", "before", "binaries", "database"):
            fresh = copy.deepcopy(doc["observation"])
            fresh[field] = None
            with self.assertRaises(ValueError):
                check_observation(doc, fresh)
        from assessment import pairs
        sample = {"Results": [{"Packages": [{"Name": "tools", "ID": "tools@1.2"}]}]}
        with self.assertRaises(ValueError):
            pairs(sample, {"tools", "runtime"}, "1.2")

    def test_signed_inputs_are_exact_and_exclude_unverified_claims(self):
        from vex import documents, check_files
        import tempfile
        files = documents()
        index = json.loads(files["index.json"])
        self.assertNotIn("libpng1.6", {a["source"] for a in index["targets"]})
        doc = json.loads(files["49081658157.json"])
        statement, = doc["statements"]
        self.assertEqual(statement["status"], "fixed")
        self.assertEqual(statement["vulnerability"]["name"], "CVE-2025-61144")
        product, = statement["products"]
        self.assertIn("libtiff-tools@4.5.0-6%2Bdeb12u5%2Bgetpatched1", product["@id"])
        self.assertIn("fc32eff22f47c221cc2a417887dbc28ecba18c66748bad933a07bb4b1d913c25", product["@id"])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            for name, data in files.items():
                (path / name).write_bytes(data)
            check_files(path)
            (path / "49081658157.json").write_bytes(b"{}")
            with self.assertRaises(ValueError):
                check_files(path)

    def test_preflight_refuses_a_signature_for_the_wrong_bytes(self):
        from vex import check_deployed
        def changed(url, dest, limit):
            dest.write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "deployed"):
            check_deployed(49081658157, changed)
