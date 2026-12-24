"""Exercise verification classification with inert metadata and no package execution."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))


class IndependentEvidence(unittest.TestCase):
    def setUp(self):
        self.row = dict(source="sample", target="ubuntu-focal-amd64", baseVersion="1", version="2",
                        checkedCves=["CVE-2025-12345"])
        self.policy = dict(distribution="Ubuntu", release="focal", architecture="amd64")
        self.images = {"baseline": "sha256:" + "a"*64, "patched": "sha256:" + "b"*64}
        self.pair = {
            phase: dict(self.policy, runner="getpatched-platform-regression/1", runnerSha256="c"*64,
                        imageId=self.images[phase], source="sample", targetId=self.row["target"],
                        phase=phase, verificationId="1"*32, installedVersion=version, expectedVersion=version,
                        passed=True, checks=[dict(cve="CVE-2025-12345", testId="test", passed=True)])
            for phase, version in (("baseline", "1"), ("patched", "2"))}
        self.rerun = {phase: dict(r, verificationId="2"*32) for phase, r in self.pair.items()}

    def test_msgpack_reports_bind_the_binary_and_python_module_in_both_runs(self):
        from independent_evidence import confirm_pair
        for suite, base, binary in (("bookworm", "1.0.3-2", "1.0.3-2+b1"),
                                    ("trixie", "1.0.3-3", "1.0.3-3+b4")):
            row = dict(self.row, source="python-msgpack", target=f"debian-{suite}-amd64",
                       baseVersion=base, version=base+"+getpatched1", checkedCves=["CVE-2026-57585"])
            policy = dict(distribution="Debian", release=suite, architecture="amd64")
            pair = deepcopy(self.pair)
            for phase, version in (("baseline", binary), ("patched", row["version"])):
                check = dict(cve="CVE-2026-57585", testId="python-msgpack-unpacker-error-reuse",
                             passed=True, timedOut=False, installedPackage="python3-msgpack",
                             installedPackageVersion=version,
                             stdout="module_path=/usr/lib/python3/dist-packages/msgpack/__init__.py\n"
                                    "debian_package=python3-msgpack\nmodule_owner=python3-msgpack\n"
                                    f"debian_package_version={version}\n")
                pair[phase].update(policy, source=row["source"], targetId=row["target"],
                                   installedVersion=version, expectedVersion=version, checks=[check])
            other = {k: dict(v, verificationId="2"*32) for k,v in pair.items()}
            confirm_pair(row, policy, self.images, pair, other)
            for phase in pair:
                for bad in (dict(installedPackageVersion=base), dict(installedPackage="other"),
                            dict(stdout=""), dict(timedOut=True),
                            dict(stdout=pair[phase]["checks"][0]["stdout"]+"module_owner=other\n")):
                    changed = deepcopy(other)
                    changed[phase]["checks"][0].update(bad)
                    with self.assertRaises(ValueError):
                        confirm_pair(row, policy, self.images, pair, changed)

    def test_two_distinct_executions_must_each_cover_the_same_image_pair(self):
        from independent_evidence import confirm_pair
        def confirm(rerun):
            return confirm_pair(self.row, self.policy, self.images, self.pair, rerun)
        confirm(self.rerun)
        for key, bad in [("imageId", "sha256:" + "e"*64), ("verificationId", "3"*32),
                         ("runnerSha256", "d"*64), ("architecture", "arm64"), ("release", "jammy"),
                         ("source", "other"), ("installedVersion", "1"), ("passed", False),
                         ("checks", []), ("checks", self.pair["patched"]["checks"]*2),
                         ("checks", [dict(cve="CVE-2025-12345", testId="other", passed=True)])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                confirm(dict(self.rerun, patched=dict(self.rerun["patched"], **{key: bad})))
        with self.assertRaises(ValueError):
            confirm(self.pair)
        self.images["patched"] = self.images["baseline"]
        with self.assertRaises(ValueError):
            confirm(self.rerun)

    def test_candidate_cannot_switch_the_test_in_both_executions(self):
        from independent_evidence import confirm_pair
        for pair in (self.pair, self.rerun):
            pair["patched"]["checks"] = [dict(cve="CVE-2025-12345", testId="other", passed=True)]
        with self.assertRaises(ValueError):
            confirm_pair(self.row, self.policy, self.images, self.pair, self.rerun)
        for pair in (self.pair, self.rerun):
            pair["baseline"]["checks"] = [dict(cve="CVE-2025-12345", passed=True)]
            pair["patched"]["checks"] = [dict(cve="CVE-2025-12345", passed=True), dict(passed=True)]
        confirm_pair(self.row, self.policy, self.images, self.pair, self.rerun)

    def test_curl_scans_require_both_installed_binaries_even_with_matching_digests(self):
        from independent_evidence import confirm_scans, digest
        names = ["curl", "libcurl4t64"]
        row = dict(source="curl", target="debian-trixie-amd64", baseVersion="1", version="2")
        cve = "CVE-2026-94266"
        target = dict(architecture="amd64", release="trixie", advisoryPackages=names,
                      targetCves=[cve], advisoryPackagesByCve={cve: names})
        feed, hashes = b"feed", dict(baseline="a"*64, patched="b"*64)

        def verify(change=None, separator="\n"):
            links = dict(feedSha256=digest(feed), verificationFeedSha256=digest(feed))
            scans, inventories = {}, {}
            for step, phase, version in (("before", "baseline", "1"), ("after", "patched", "2")):
                data = [f"Package: {name}\nArchitecture: amd64\nVersion: {version}\nStatus: install ok installed\n"
                        for name in names]
                if change and change[0] == step:
                    data[change[1]] = change[2](data[change[1]])
                inventories[step] = separator.join(data).encode()
                ids = [cve] if step == "before" else []
                report = dict(scanner="getpatched-dpkg-osv/1", release="trixie", architecture="amd64",
                              advisoryFeedMode="candidate-verification-only", advisoryFeedSha256=digest(feed),
                              statusFileSha256=digest(inventories[step]), scannedPackageVersions=dict.fromkeys(names, version),
                              findings=[dict(id=i, package=n, version=version) for i in ids for n in names],
                              findingsById=ids, imageId=self.images[phase], regressionImageIds=self.images,
                              regressionReportSha256=hashes, packagePolicySha256="f"*64, targetId=row["target"],
                              regressionVerifiedCandidate=[dict(source="curl", targetId=row["target"])])
                scans[step] = json.dumps(report).encode()
                links[step] = dict(imageId=self.images[phase], targetFindingIds=ids,
                                   statusSha256=digest(inventories[step]), reportSha256=digest(scans[step]))
            confirm_scans(row, "f"*64, target, self.images, hashes, links, scans, feed, inventories)

        verify()
        verify(separator="\n\n")
        for step in ("before", "after"):
            for index in range(2):
                for mutate in (lambda s: "", lambda s: s + "\n" + s,
                               lambda s: s + "\n\n" + s,
                               lambda s: s.replace("amd64", "arm64"),
                               lambda s: s.replace("installed", "unpacked"),
                               lambda s: s.replace("Version: ", "Version: 9"),
                               lambda s: s + "Version: 9\n"):
                    with self.subTest(step=step, package=names[index]), self.assertRaises(ValueError):
                        verify((step, index, mutate))

    def test_scanner_reports_must_bind_the_observed_images_hashes_and_findings(self):
        from independent_evidence import confirm_scans
        import hashlib
        hashes = dict(baseline="a"*64, patched="b"*64)
        cve = self.row["checkedCves"][0]
        target = dict(self.policy, targetCves=[cve], advisoryPackages=["sample-bin"],
                      advisoryPackagesByCve={cve: ["sample-bin"]})
        docs, links = {}, {}
        feed = b"reviewed feed"
        statuses = dict(before=b"original inventory", after=b"candidate inventory")
        links["feedSha256"] = links["verificationFeedSha256"] = hashlib.sha256(feed).hexdigest()
        for step, phase in (("before", "baseline"), ("after", "patched")):
            findings = [dict(id="CVE-2025-99999", package="other", version="9")]
            if step == "before":
                findings.append(dict(id=cve, package="sample-bin", version="1"))
            docs[step] = dict(imageId=self.images[phase], regressionImageIds=self.images,
                              scanner="getpatched-dpkg-osv/1", release="focal",
                              advisoryFeedMode="candidate-verification-only",
                              advisoryFeedSha256=links["feedSha256"],
                              statusFileSha256=hashlib.sha256(statuses[step]).hexdigest(),
                              scannedPackageVersions={"sample-bin": "1" if step == "before" else "2", "other": "9"},
                              findings=findings, findingsById=sorted(f["id"] for f in findings),
                              regressionVerifiedCandidate=[dict(source="sample", targetId=self.row["target"])],
                              regressionReportSha256=hashes if step == "after" else dict(hashes, baseline="e"*64),
                              architecture="amd64", targetId=self.row["target"], packagePolicySha256="f"*64)
            links[step] = dict(imageId=self.images[phase], targetFindingIds=self.row["checkedCves"] if step == "before" else [],
                               statusSha256=docs[step]["statusFileSha256"],
                               reportSha256=hashlib.sha256(json.dumps(docs[step]).encode()).hexdigest())

        def confirm(advisories=feed, inventories=statuses):
            scans = {name: json.dumps(doc).encode() for name, doc in docs.items()}
            confirm_scans(self.row, "f"*64, target, self.images, hashes, links, scans, advisories, inventories)

        confirm()
        original = deepcopy(docs["before"]), dict(links["before"]), self.row
        self.row = dict(self.row, source="python-msgpack", target="debian-bookworm-amd64", baseVersion="1.0.3-2")
        for step in docs:
            docs[step].update(targetId=self.row["target"],
                              regressionVerifiedCandidate=[dict(source="python-msgpack", targetId=self.row["target"])])
        for installed, accepted in (("1.0.3-2+b1", True), ("1.0.3-2", False)):
            docs["before"]["scannedPackageVersions"]["sample-bin"] = installed
            docs["before"]["findings"][1]["version"] = installed
            for step in docs:
                links[step]["reportSha256"] = hashlib.sha256(json.dumps(docs[step]).encode()).hexdigest()
            if accepted:
                confirm()
            else:
                with self.assertRaises(ValueError):
                    confirm()
        docs["before"], links["before"], self.row = original
        docs["after"].update(targetId=self.row["target"],
                             regressionVerifiedCandidate=[dict(source="sample", targetId=self.row["target"])])
        links["after"]["reportSha256"] = hashlib.sha256(json.dumps(docs["after"]).encode()).hexdigest()
        confirm()
        with self.assertRaises(ValueError):
            confirm(advisories=b"changed feed")
        with self.assertRaises(ValueError):
            confirm(inventories=dict(statuses, before=statuses["after"]))
        for step, bad in [
            ("after", {"advisoryFeedSha256": "0"*64}),
            ("before", {"statusFileSha256": "0"*64}),
            ("before", {"findings": [dict(id=cve, package="wrong", version="1")], "findingsById": [cve]}),
            ("before", {"findingsById": []}),
            ("after", {"scannedPackageVersions": {"sample-bin": "1"}}),
            ("after", {"findings": [dict(id=cve, package="sample-bin", version="2")], "findingsById": [cve]}),
        ]:
            old = docs[step]
            docs[step] = {**old, **bad}
            links[step]["reportSha256"] = hashlib.sha256(json.dumps(docs[step]).encode()).hexdigest()
            with self.subTest(step=step, bad=bad), self.assertRaises(ValueError):
                confirm()
            docs[step] = old
            links[step]["reportSha256"] = hashlib.sha256(json.dumps(old).encode()).hexdigest()
        for step, key, bad in [("before", "targetFindingIds", []), ("after", "targetFindingIds", self.row["checkedCves"]),
                               ("after", "reportSha256", "0"*64)]:
            old = links[step][key]
            links[step][key] = bad
            with self.assertRaises(ValueError):
                confirm()
            links[step][key] = old
        for key, bad in [("regressionImageIds", {}), ("regressionReportSha256", dict(hashes, baseline="f"*64)),
                         ("packagePolicySha256", "e"*64), ("regressionVerifiedCandidate", [])]:
            old = docs["after"][key]
            docs["after"][key] = bad
            links["after"]["reportSha256"] = hashlib.sha256(json.dumps(docs["after"]).encode()).hexdigest()
            with self.assertRaises(ValueError):
                confirm()
            docs["after"][key] = old

    def test_retained_decisions_are_bound_to_the_review_and_preserve_missing_proof(self):
        from verification_status import OUTPUT, validate
        from independent_evidence import RECORDS
        snapshot = json.loads(OUTPUT.read_text())
        records = json.loads(RECORDS.read_text())
        validate(snapshot, records)
        by_run = {r["run"]: r for r in records["targets"]}
        focal = by_run[49146525506]
        self.assertEqual(focal["decision"], "incomplete")
        self.assertIsNone(focal["primary"]["id"])
        self.assertIsNone(focal["scanner"])
        self.assertIsNone(focal["primary"]["patched"])
        self.assertEqual(focal["inconclusiveBaseline"], ["CVE-2025-65018"])
        self.assertEqual(len([r for r in records["targets"] if r["decision"] == "confirmed"]), 12)
        missing = deepcopy(records)
        missing["targets"].pop()
        with self.assertRaises(ValueError):
            validate(snapshot, missing)
        confirmed = next(r for r in records["targets"] if r["decision"] == "confirmed")
        for selected, mutate in (
            (focal, lambda r: r["primary"].pop("id")),
            (focal, lambda r: r["primary"].update(id="unknown")),
            (focal, lambda r: r.update(decision="confirmed")),
            (confirmed, lambda r: r.update(runnerSha256="a"*64)),
            (confirmed, lambda r: r.update(policySha256="b"*64)),
            (confirmed, lambda r: r.update(platformCommit="c"*40)),
            (confirmed, lambda r: r.update(scanner=None)),
            (confirmed, lambda r: r["scans"].update(after=r["scans"]["before"])),
            (confirmed, lambda r: r["scanner"].update(id=r["primary"]["id"])),
            (confirmed, lambda r: r["primary"].update(patched=None)),
        ):
            changed = deepcopy(records)
            mutate(next(r for r in changed["targets"] if r["run"] == selected["run"]))
            with self.assertRaises(ValueError):
                validate(snapshot, changed)
        snapshot["targets"][0]["version"] += ".changed"
        with self.assertRaises(ValueError):
            validate(snapshot, records)

    def test_offline_classification_reports_the_hold_without_authorizing_dispatch(self):
        import subprocess
        result = subprocess.run([sys.executable, "-B", ROOT / "scripts/verification_status.py", "--check"],
                                cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("12/13 independently confirmed", result.stdout)
        self.assertIn("HOLD libpng1.6 ubuntu-focal-amd64", result.stdout)
        self.assertIn("CVE-2025-65018", result.stdout)
        self.assertIn("Candidate security checks did not run", result.stdout)
        self.assertIn("docs/independent-verification.md", result.stdout)

    def test_policy_drift_invalidates_retained_and_reused_evidence(self):
        from verification_status import OUTPUT, validate
        snapshot = json.loads(OUTPUT.read_text())
        row = snapshot["targets"][0]
        for field in ("baselineVersion", "packageVersion"):
            policy = json.loads((ROOT / "packages.json").read_text())
            policy["packages"][row["source"]]["targets"][row["target"]][field] += ".changed"
            with self.assertRaisesRegex(ValueError, "version"):
                validate(snapshot, policy=policy)
        policy = json.loads((ROOT / "packages.json").read_text())
        held = policy["packages"]["libpng1.6"]["targets"]["ubuntu-focal-amd64"]
        held["followUpAssessments"]["CVE-2026-22695"]["regressionTestId"] += "-changed"
        with self.assertRaisesRegex(ValueError, "scope"):
            validate(snapshot, policy=policy)

    def test_a_replay_cannot_rebind_the_original_assessment_to_a_changed_fix(self):
        from independent_evidence import RECORDS, scope_hash
        from verification_status import OUTPUT, reviewed_target, validate
        snapshot = json.loads(OUTPUT.read_text())
        records = json.loads(RECORDS.read_text())
        policy = json.loads((ROOT / "packages.json").read_text())
        row = next(r for r in snapshot["targets"] if r["source"] == "libpng1.6")
        target = policy["packages"][row["source"]]["targets"][row["target"]]
        target["followUpAssessments"]["CVE-2026-22695"]["fixedBy"] = "f"*40
        # Even a freshly recomputed scope must agree with the historical pin.
        record = next(r for r in records["targets"] if r["run"] == row["run"])
        record["scopeSha256"] = scope_hash(reviewed_target(row, policy))
        with self.assertRaisesRegex(ValueError, "scope"):
            validate(snapshot, records, policy)

    def test_summary_lists_holds_even_outside_the_current_catalogue(self):
        from contextlib import redirect_stdout
        from io import StringIO
        from verification_status import summary
        output = StringIO()
        with redirect_stdout(output):
            summary({"targets": []}, {"targets": []})
        self.assertIn("HOLD libpng1.6 ubuntu-focal-amd64", output.getvalue())
