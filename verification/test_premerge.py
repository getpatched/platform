"""Inert verification metadata only. Never invoke a package, scanner or network."""
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import premerge as p


def raw(value):
    return json.dumps(value, sort_keys=True).encode()


def hashed(value):
    return p.digest(raw(value))


class DraftReview(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.policy = Path(tmp.name) / "policy.json"
        self.archive = Path(tmp.name) / "reports.zip"
        key = "ubuntu-focal-amd64"
        source = "sample"
        cve = "CVE-2025-12345"
        self.enterContext(patch.dict(p.SUMMARIES, {cve: "Sample advisory for metadata tests"}))
        policy = json.loads((ROOT / "packages.json").read_bytes())
        profile = policy["targets"][key]
        access = next(pkg["targets"][key]["releaseAccess"] for pkg in policy["packages"].values()
                      if key in pkg["targets"])
        scope = dict(binaryPackages=["sample-bin"], regressionPackages=["sample-dev"], targetCves=[cve], targetCve=cve, releaseSerial=1,
                     advisoryPackages=["sample-bin"], advisoryPackagesByCve={cve: ["sample-bin"]})
        target = dict(scope, baselineVersion="1", packageVersion="1+getpatched1", releaseAccess=access, advisory="example",
                      candidateStatus="unverified-development-candidate")
        policy["packages"][source] = dict(targets={key: target})
        self.policy.write_bytes(raw(policy))
        ci = dict(package=source, target=key, base="a"*40, head="b"*40, branch="main",
                  merge="c"*40, tree="d"*40, pr=2, run=3, attempt=1, artifact=5,
                  digest="sha256:" + "e"*64, pin=p.PREVIOUS_TOOLING)
        self.github_fixture(ci)
        binding = dict(source=source, target=key, patch="f"*64, version="1+getpatched1", advisory=cve,
                       binaries={"sample-bin_1+getpatched1_amd64.deb": "1"*64}, sourceBundle={"sample_1+getpatched1.dsc": "2"*64})
        binding["binaries"]["sample-dev_1+getpatched1_all.deb"] = "9"*64
        assets = [dict(name="sample_1.dsc", bytes=40, sha256="4"*64),
                  dict(name="sample_1.orig.tar.gz", bytes=1024, sha256="5"*64),
                  dict(name="sample_1.debian.tar.xz", bytes=512, sha256="6"*64)]
        for asset in assets:
            asset["url"] = "https://archive.ubuntu.com/fixture/" + asset["name"]
        binding["sourceBundle"][assets[1]["name"]] = assets[1]["sha256"]
        binding["sourceBundle"]["sample_1+getpatched1.debian.tar.xz"] = "6"*64
        receipt = dict(trial=p.row_hash(binding), ci=ci, files={}, originalSourceCompared=True,
                       status="hold", releaseAuthorized=False, advisoryVerified=False, mode="pre-merge inputs only")
        self.request = dict(receipt=receipt, binding=binding, policySha256=hashed(policy), tests={cve: "approved"})
        fields = dict(source=source, targetId=key)
        env = dict(distribution="Ubuntu", release="focal", architecture="amd64")
        common = dict(fields, platformPolicySha256=hashed(policy), recipeManifestSha256="3"*64,
                      releaseSerial=1, sourceDescriptor=assets[0],
                      patches=[dict(cves=[cve], sha256=binding["patch"], kind="security", id=cve, sourceVersion="1")])
        self.docs = {
            "source-provenance.json": dict(common, baseVersion="1", packageVersion="1+getpatched1", patchMetadataSha256="7"*64,
                                           recipeCommit=ci["merge"], sourceFiles=assets[1:], downloadedSources=assets),
            "package-policy.json": dict(scope, **fields, **env, version="1+getpatched1", baseVersion="1",
                                        releaseVersion=profile["releaseVersion"], releaseAccess=access,
                                        sponsorDelayHours=access["sponsorDelayHours"], builderPackages=[],
                                        earlyBinaryLicenseId=access.get("earlyBinaryLicenseId"),
                                        publicContributionsSpdx=policy["licenses"]["publicContributions"]["spdx"],
                                        advisoryEcosystem=profile["advisoryEcosystem"], packageEcosystem=profile["packageEcosystem"],
                                        candidateStatus=target["candidateStatus"], ubuntuProEsmCompatibility="not-applicable",
                                        patches=[cve], buildPatches=[]),
            "build-provenance.json": dict(common, version="1+getpatched1", sourceCommit=ci["merge"],
                                          baseImage=profile["baseImage"], archiveSnapshot=profile["archiveSnapshot"],
                                          scannerImage=policy["scanner"]["image"],
                                          publication="none; binary outputs remained inside the disposable container",
                                          downloadedSourceAssets=[dict(item) for item in assets]),
            "binary-manifest.json": dict(fields, sourceVersion="1", version="1+getpatched1", architecture="amd64",
                                         packages=[dict(name="sample-bin_1+getpatched1_amd64.deb", sha256="1"*64, bytes=123,
                                                        control="Package: sample-bin\nVersion: 1+getpatched1\nArchitecture: amd64\n")]),
            "release-eligibility.json": dict(fields, sourceCommit=ci["merge"], sourceVersion="1+getpatched1",
                                              schemaVersion=1, reason="candidate status is not approved for release",
                                              candidateStatus=target["candidateStatus"], candidateVerified=False, supportScope=key,
                                              ubuntuProEsmCompatibility="not-applicable",
                                              verificationChecksPassed=True, releaseEligible=False, releaseSerial=1),
            "repository-smoke.json": dict(fields, version="1+getpatched1", suite="focal", architecture="amd64",
                                           clientBaseImage=profile["baseImage"],
                                           supportScope=key, component="main", ubuntuProEsmCompatibility="not-applicable",
                                           publication="none; repository and temporary signing key were discarded after the isolated target client test",
                                           binaryPackages=["sample-bin"], inReleaseVerified=True,
                                           releaseGpgVerified=True, byHashSha256=True, sourcePackageFetched=True),
            "upstream-evidence.json": dict(fields, version="1+getpatched1", minimum=1, observed=2),
            "installed-hooks.json": dict(target=key, version="1+getpatched1", passed=["smoke", "compatibility"],
                                         sha256=dict(binding["binaries"]), distroTests=[]),
        }
        self.docs["binary-manifest.json"]["packages"].append(dict(
            name="sample-dev_1+getpatched1_all.deb", sha256="9"*64, bytes=42,
            control="Package: sample-dev\nVersion: 1+getpatched1\nArchitecture: all\n"))
        self.docs["release-candidates.json"] = dict(
            fields, sourceCommit=ci["merge"], sourceVersion="1+getpatched1", platformPolicySha256=hashed(policy),
            architecture="amd64", distribution="focal",
            publication="not published; runner-local candidates for a protected staging job",
            packages=[dict(name="sample-bin_1+getpatched1_amd64.deb", package="sample-bin", sha256="1"*64,
                           version="1+getpatched1", architecture="amd64", bytes=123)],
            sourceFiles=[dict(name=name, sha256=sha, bytes=1024 if name == assets[1]["name"] else 512)
                         for name, sha in binding["sourceBundle"].items()],
            provenanceFiles=[dict(name=n, sha256=hashed(self.docs[n]), bytes=len(raw(self.docs[n])))
                             for n in ("source-provenance.json", "build-provenance.json")])
        for name in ("source-provenance.json", "package-policy.json"):
            receipt["files"][name] = hashed(self.docs[name])
        images = {"baseline": "sha256:" + "4"*64, "patched": "sha256:" + "5"*64}
        self.docs["scan-images.json"] = {k + "ImageId": v for k, v in images.items()}
        runner = p.digest((ROOT / "verification/regression.py").read_bytes())
        hashes = {}
        for phase, version in (("baseline", "1"), ("patched", "1+getpatched1")):
            for suffix, invocation in (("", "1"), ("-verified-by-scanner", "2")):
                report = dict(fields, **env, phase=phase, verificationId=invocation*32, passed=True,
                              imageId=images[phase], runner="getpatched-platform-regression/1",
                              runnerSha256=runner, installedVersion=version, expectedVersion=version,
                              checks=[dict(cve=cve, testId="approved", passed=True)])
                self.docs[phase + "-regression" + suffix + ".json"] = report
                hashes[phase] = hashed(report)
        feed = p.build_feed(policy, frozenset({(source,key)}))
        self.docs["sample-verification-advisory-osv.json"] = feed
        links = dict(feedSha256=hashed(feed), verificationFeedSha256=hashed(feed),
                     findings=[dict(id=cve, evidence=dict(sourceCommit=ci["merge"]))],
                     rawTrivyBaselineTargetFindingIds=[], rawTrivyPatchedTargetFindingIds=[],
                     baselineTargetFindingIds=[cve], patchedTargetFindingIds=[], unrelatedFindingIds=["OTHER"])
        for step, phase, version in (("before", "baseline", "1"), ("after", "patched", "1+getpatched1")):
            status = ("Package: sample-bin\nStatus: install ok installed\nArchitecture: amd64\n"
                      f"Version: {version}\n").encode()
            status += b"\n" + status.replace(b"sample-bin", b"sample-dev").replace(b"amd64", b"all")
            self.docs["sample-getpatched-status-" + step + ".txt"] = status
            ids = [cve] if step == "before" else []
            scan = dict(env, scanner="getpatched-dpkg-osv/1", advisoryFeedMode="candidate-verification-only",
                        advisoryFeedSha256=hashed(feed), statusFileSha256=p.digest(status),
                        scannedPackageVersions={"sample-bin": version}, imageId=images[phase],
                        findings=[dict(id=i, package="sample-bin", version=version) for i in ids + ["OTHER"]],
                        findingsById=ids + ["OTHER"], regressionImageIds=images, targetId=key,
                        assessedFollowUpCves=[], summary=dict(scannedPackages=1, vulnerablePackages=1, findingCount=len(ids)+1),
                        regressionVerifiedCandidate=[fields], regressionReportSha256=hashes,
                        packagePolicySha256=hashed(policy))
            self.docs["sample-getpatched-scan-" + step + ".json"] = scan
            links[step] = dict(statusSha256=p.digest(status), reportSha256=hashed(scan),
                               targetFindingIds=ids, imageId=images[phase], unrelatedFindingIds=["OTHER"])
        scanner = dict(policy["scanner"])
        trivy = dict(unrelatedFindings=[])
        for step, phase in (("before", "baseline"), ("after", "patched")):
            version = "1" if step == "before" else "1+getpatched1"
            binary = dict(Name="sample-bin", ID="sample-bin@" + version, Arch="amd64", Version=version)
            helper = dict(Name="sample-dev", ID="sample-dev@" + version, Arch="all", Version=version)
            report = dict(ArtifactName=step, Metadata=dict(ImageID=images[phase]), Results=[dict(Packages=[binary, helper])])
            self.docs["sample-trivy-" + step + ".json"] = report
            trivy[step] = dict(sha256=hashed(report), packageCount=2, findingCount=0, targetFindings=[])
            scanner[step] = dict(reportSha256=hashed(report), imageId=images[phase], databaseSha256=scanner["databaseSha256"])
            self.docs["sample-trivy-" + step + "-metadata.json"] = dict(
                scanner[step], phase=step, scannerImage=scanner["image"], databaseReference=scanner["databaseReference"])
        self.docs["advisory-comparison.json"] = dict(fields, **env, scanner=scanner, trivy=trivy,
                                                      assessment=dict(rawTrivyTargetFindingsAfter=[], unrelatedTrivyFindingsPreserved=True),
                                                      sourceCommit=ci["merge"], baselineVersion="1",
                                                      patchedVersion="1+getpatched1", regression=dict(targetCves=[cve]),
                                                      passed=True, aptToAdvisoryIntegration=links)

    def github_fixture(self, ci):
        repo = dict(full_name="getpatched/packaging-sample", private=False)
        pr = dict(number=2, draft=True, state="open", mergeable=True, auto_merge=None,
                  base=dict(repo=repo, ref="main", sha=ci["base"]), head=dict(repo=repo, ref="candidate", sha=ci["head"]),
                  merge_commit_sha=ci["merge"])
        run = dict(id=3, run_attempt=1, status="completed", conclusion="success", head_sha=ci["head"],
                   path=".github/workflows/package-ci.yml", repository=repo, head_repository=repo,
                   pull_requests=[dict(pr, base=dict(pr["base"]), head=dict(pr["head"]))],
                   head_branch="candidate", event="pull_request",
                   referenced_workflows=[dict(path=p.PACKAGE_CI + ci["pin"], sha=ci["pin"])])
        artifact = dict(name="package-build-inputs-ubuntu-focal-amd64-1", id=5, expired=False,
                        digest=ci["digest"], workflow_run=run)
        jobs = [dict(name="package / " + name, conclusion="success", run_id=3, run_attempt=1, head_sha=ci["head"])
                for name in ("Recipe validation", "Package CI", "Build and test (ubuntu-focal-amd64)")]
        jobs[-1]["steps"] = [dict(name=name, conclusion="success") for name in (
            "Build, test and install", f"Require upstream and installed test evidence ({ci['pin']})",
            "Validate required build evidence", "Upload verified build inputs")]
        self.api = {"pulls/2": pr, "actions/runs/3": run,
                    "git/commits/" + ci["merge"]: dict(sha=ci["merge"], tree={"sha": ci["tree"]},
                                                       parents=[pr["base"], pr["head"]]),
                    "branches/main": dict(name="main", protected=True, commit=pr["base"]),
                    "branches/getpatched%2Ffocal": dict(name="getpatched/focal", protected=True, commit=pr["base"]),
                    "actions/runs/3/attempts/1/jobs?per_page=100": dict(total_count=3, jobs=jobs),
                    "actions/runs/3/artifacts?per_page=100": dict(total_count=1, artifacts=[artifact])}

    def get(self, url):
        self.assertTrue(url.startswith("sample/"))
        return self.api[url.split("/", 1)[1]]

    def write_archive(self):
        with zipfile.ZipFile(self.archive, "w") as archive:
            for name, value in self.docs.items():
                archive.writestr(name, value if isinstance(value, bytes) else raw(value))
        self.request["evidenceSha256"] = p.digest(self.archive.read_bytes())

    def check(self, api=None):
        self.write_archive()
        return p.review(raw(self.request), hashed(self.request), self.policy, self.archive, api or self.get)

    def test_complete_and_cli(self):
        outcome = self.check()
        self.assertEqual(outcome["status"], "evidence-consistent")
        self.assertEqual(outcome["otherFindings"]["after"], ["OTHER"])
        path = self.policy.parent / "request.json"
        path.write_bytes(raw(self.request))
        args = ["--request", str(path), "--sha256", hashed(self.request),
                "--policy", str(self.policy), "--archive", str(self.archive)]
        with patch.object(p, "github", self.get), patch("sys.stdout", new_callable=io.StringIO) as stdout:
            self.assertEqual(p.main(args), 0)
            report = json.loads(stdout.getvalue())
            self.assertFalse(report["mergeAuthorized"] or report["releaseAuthorized"])
            self.archive.write_bytes(b"changed")
            self.assertEqual(p.main(args), 1)

    def test_partial_build_is_diagnostic_only(self):
        directory = self.policy.parent
        output = directory/"output"
        output.mkdir()
        build = dict(self.docs["build-provenance.json"], verificationScope="build-only")
        hold = dict(self.docs["release-eligibility.json"], mode="build-only", status="hold",
                    releaseEligible=False, releaseAuthorized=False, verificationChecksPassed=False)
        manifest = self.docs["binary-manifest.json"]
        def save():
            lines = []
            for name, value in (("build-provenance",build),("build-only-hold",hold),("binary-manifest",manifest)):
                path = output/(name+".json")
                path.write_bytes(raw(value))
                lines.append(hashed(value)+"  output/"+path.name)
            data = ("\n".join(lines)+"\n").encode()
            (directory/"CHECKSUMS").write_bytes(data)
            return p.digest(data)
        def run(pin):
            result = p.review(raw(self.request), hashed(self.request), self.policy, None, self.get,
                              build_dir=directory, build_pin=pin)
            self.assertEqual(result["status"],"hold")
            return result
        pin = save()
        artifact = self.api["actions/runs/3/artifacts?per_page=100"]["artifacts"][0]
        with patch.dict(artifact, expired=True):
            result = run(pin)
            self.assertEqual(result["partialBuild"]["matchedBinaries"],2)
            self.assertIn("Stale package CI evidence", result["gaps"])
            self.assertIn("Stale package CI evidence", run("0"*64)["gaps"])
        self.assertNotIn("partialBuild",run("0"*64))
        (output/"binary-manifest.json").write_bytes(b"{}")
        self.assertNotIn("partialBuild",run(pin))
        for obj, change in [(build,dict(sourceCommit="0"*40)), (hold,dict(releaseAuthorized=True)),
                            (manifest,dict(packages=manifest["packages"]*2)),
                            (manifest,dict(packages=manifest["packages"][:1]))]:
            with patch.dict(obj,change):
                self.assertNotIn("partialBuild",run(save()))

    def test_independent_producer_receipt(self):
        import draft_evidence as collector
        import subprocess
        from types import SimpleNamespace
        self.write_archive()
        directory = self.policy.parent
        def save(name, value):
            path = directory/name
            path.write_bytes(raw(value))
            return path
        request = save("request", {k:self.request[k] for k in ("receipt","binding","policySha256")})
        cases = save("cases", self.request["tests"])
        key = directory/"fixture"
        # Disposable fixture identity, never an operator credential or release key.
        subprocess.run(["/usr/bin/ssh-keygen","-q","-t","ed25519","-N","","-f",str(key)],check=True)
        public = key.with_suffix(".pub")
        import draft_producer as producer
        statement = directory/"statement"
        source = SimpleNamespace(request=request, cases=cases, policy=self.policy,
            archive=self.archive, output=statement, sha256=p.digest(request.read_bytes()),
            policy_sha256=self.request["policySha256"], cases_sha256=p.digest(cases.read_bytes()),
            archive_sha256=self.request["evidenceSha256"])
        with patch.object(source,"archive_sha256","0"*64), self.assertRaises(ValueError):
            producer.prepare(source)
        with patch.object(p,"review",return_value=dict(status="hold",gaps=["missing"])):
            self.assertEqual(producer.prepare(source)["gaps"], ["missing"])
        self.assertFalse(statement.exists())
        with patch.object(p,"github",self.get):
            prepared = producer.prepare(source)
            self.assertEqual(prepared["status"],"prepared-unsigned")
            self.assertFalse(prepared["mergeAuthorized"] or prepared["releaseAuthorized"])
            self.assertEqual(statement.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                producer.prepare(source)
        self.assertEqual(prepared["statementSha256"],p.digest(statement.read_bytes()))
        subprocess.run(["/usr/bin/ssh-keygen","-Y","sign","-q","-f",str(key),
                        "-n","getpatched-draft-reports-v1",str(statement)],check=True)
        args = SimpleNamespace(request=request, cases=cases, key=public, policy=self.policy,
            archive=self.archive, statement=statement, signature=statement.with_suffix(".sig"),
            sha256=p.digest(request.read_bytes()), policy_sha256=self.request["policySha256"],
            cases_sha256=p.digest(cases.read_bytes()),key_sha256=p.digest(public.read_bytes()))
        with patch.object(p,"github",self.get):
            result = collector.collect(args)
        self.assertEqual(result["status"],"evidence-consistent")
        self.assertFalse(result["mergeAuthorized"] or result["releaseAuthorized"])
        for field in ("archive","statement","request","policy","cases","key"):
            path = getattr(args,field)
            original = path.read_bytes()
            path.write_bytes(original+b" ")
            with self.subTest(field=field), patch.object(p,"review") as review, self.assertRaises(ValueError):
                collector.collect(args)
            review.assert_not_called()
            path.write_bytes(original)
        with patch.object(args,"signature",request),self.assertRaises(ValueError):
            collector.collect(args)

    def test_cli_reports_missing_coverage_alongside_stale_ci(self):
        def held():
            self.write_archive()
            path = self.policy.parent / "request.json"
            path.write_bytes(raw(self.request))
            args = ["--request", str(path), "--sha256", hashed(self.request),
                    "--policy", str(self.policy), "--archive", str(self.archive)]
            with patch.object(p, "github", self.get), patch("sys.stdout", new_callable=io.StringIO) as stdout:
                self.assertEqual(p.main(args), 1)
                result = json.loads(stdout.getvalue())
                self.assertEqual(result["status"], "hold")
                self.assertFalse(result["mergeAuthorized"] or result["releaseAuthorized"])
                return result["gaps"]
        artifact = self.api["actions/runs/3/artifacts?per_page=100"]["artifacts"][0]
        with patch.dict(artifact, expired=True), patch.dict(self.request, tests={}):
            gaps = held()
            self.assertIn("Stale package CI evidence", gaps)
            self.assertIn("No approved installed test coverage", gaps)
        reason = "Verification on hold for sample ubuntu-focal-amd64 at " + "b"*40 + ". " + "Details. "*30
        with patch.object(p, "require_fresh_attempt", side_effect=ValueError(reason)):
            self.assertEqual(held(), ["Verification on hold. Review verification/holds.json before retrying."])
        del self.docs["baseline-regression.json"]["checks"]
        self.assertEqual(held(), ["Incomplete installed test coverage in baseline-regression.json"])

    def test_holds(self):
        self.check()
        receipt = self.request["receipt"]
        result = p.review(raw(receipt), hashed(receipt), None, None, self.get)
        self.assertEqual(result["status"], "hold")
        self.assertIn("No approved installed test coverage", result["gaps"])
        for obj, change in [(self.request, {"tests": {"CVE-2025-12347": "other"}}),
                            (receipt, {"originalSourceCompared": False})]:
            with patch.dict(obj, change):
                self.assertEqual(self.check()["status"], "hold")
        with patch.object(p, "require_fresh_attempt", side_effect=ValueError("held revision")):
            self.assertRaisesRegex(ValueError, "held revision", self.check)
        with patch.object(p, "tooling_ref", return_value=p.PREVIOUS_TOOLING):
            held = self.check()
            self.assertEqual(held["status"], "hold")
            self.assertIn("installed-runtime", held["gaps"][0])
        with patch.dict(p.SUMMARIES, {}):
            del p.SUMMARIES["CVE-2025-12345"]
            self.assertEqual(self.check()["status"], "hold")
        self.assertRaises(ValueError, p.review, raw(receipt), "0"*64, None, None, self.get)

    def test_distinct_installed_baselines_hold_without_rewriting_source(self):
        receipt = self.request["receipt"]
        for key, base, installed in (("debian-bookworm-amd64", "1.0.3-2", "1.0.3-2+b1"),
                                     ("debian-trixie-amd64", "1.0.3-3", "1.0.3-3+b4")):
            with self.subTest(key=key), patch.dict(receipt["ci"], package="python-msgpack", target=key), \
                    patch.object(p, "live"):
                row = dict(source="python-msgpack", target=key, baseVersion=base)
                self.assertEqual(p.installed_baseline(row), installed)
                self.assertEqual(p.reviewed_target(row)["baselineVersion"], base)
                result = p.review(raw(receipt), hashed(receipt), None, None)
                self.assertEqual(result["status"], "hold")
                self.assertIn("binary rebuild", " ".join(result["gaps"]))

    def test_missing_and_mismatched(self):
        for name in list(self.docs):
            with self.subTest(name=name), patch.dict(self.docs, {}):
                del self.docs[name]
                self.assertRaisesRegex(ValueError, "Missing reports: " + name, self.check)
        baseline = self.docs["baseline-regression.json"]
        for record, change in [
            (baseline, dict(installedVersion="1+getpatched1")), (baseline, dict(verificationId="2"*32)),
            (baseline, dict(runnerSha256="0"*64)), (baseline["checks"][0], dict(passed=False)),
            (self.docs["patched-regression.json"], dict(imageId="sha256:"+"4"*64)),
            (self.docs["binary-manifest.json"]["packages"][0], dict(sha256="7"*64)),
            (self.docs["build-provenance.json"], dict(verificationScope="build-only")),
            (self.docs["build-provenance.json"], dict(patches=[])),
            (self.docs["advisory-comparison.json"], dict(sourceCommit="5"*40)),
            (self.docs["advisory-comparison.json"], dict(distribution="Debian", release="bookworm", architecture="arm64")),
            (self.docs["advisory-comparison.json"]["scanner"]["after"], dict(imageId="sha256:" + "4"*64)),
            (self.docs["advisory-comparison.json"]["aptToAdvisoryIntegration"], dict(patchedTargetFindingIds=["CVE-2025-12345"])),
            (self.docs["advisory-comparison.json"]["aptToAdvisoryIntegration"]["findings"][0]["evidence"], dict(sourceCommit="2"*40)),
            (self.docs["advisory-comparison.json"]["assessment"], dict(rawTrivyTargetFindingsAfter=["OTHER"])),
            (self.docs["sample-verification-advisory-osv.json"], dict(vulns=[])),
            (self.docs["repository-smoke.json"], dict(clientBaseImage="different")),
            (self.docs["repository-smoke.json"], dict(supportScope="other")),
            (self.docs["repository-smoke.json"], dict(publication="published")),
            (self.docs["sample-trivy-before-metadata.json"], dict(phase="after")),
            (self.docs["upstream-evidence.json"], dict(architecture="arm64")),
            (self.docs["release-eligibility.json"], dict(releaseSerial=99)),
            (self.docs["release-eligibility.json"], dict(candidateStatus="development-verified-production-release-pending")),
            (self.docs["release-eligibility.json"], dict(candidateVerified=True)),
            (self.docs["release-eligibility.json"], dict(supportScope="other")),
            (self.docs["sample-trivy-before.json"], dict(ArtifactName="other")),
            (self.docs["sample-trivy-after.json"], dict(ArtifactName="other")),
            (self.docs["advisory-comparison.json"]["regression"], dict(targetCves=["CVE-2025-99999"])),
            (self.docs["installed-hooks.json"], dict(sha256={"sample-bin_1+getpatched1_amd64.deb": "a"*64})),
            (self.docs["installed-hooks.json"], dict(passed={"smoke": False, "compatibility": False})),
            (self.docs["installed-hooks.json"], dict(passed="smoke compatibility")),
            (self.docs["release-candidates.json"]["packages"][0], dict(sha256="b"*64)),
            (self.docs["release-candidates.json"], dict(publication="published")),
            (self.docs["release-candidates.json"]["sourceFiles"][0], dict(sha256="c"*64)),
            (self.docs["release-candidates.json"]["provenanceFiles"][0], dict(sha256="d"*64)),
            (self.docs["release-eligibility.json"], dict(releaseEligible=True)),
            (self.docs["repository-smoke.json"], dict(sourcePackageFetched=False)),
            (self.docs["upstream-evidence.json"], dict(observed=0)),
            (self.docs["sample-getpatched-scan-after.json"], dict(findings=[])),
            (self.docs["package-policy.json"], dict(targetId="other")),
        ]:
            with self.subTest(change=change), patch.dict(record, change):
                self.assertRaises(ValueError, self.check)
        with patch.dict(self.request, tests={"CVE-2025-12345": "wrong-case"}):
            self.assertRaisesRegex(ValueError, "approved test", self.check)
        self.request["binding"]["advisory"] = "CVE-2025-99999"
        self.request["receipt"]["trial"] = p.row_hash(self.request["binding"])
        self.assertRaisesRegex(ValueError, "advisory scope", self.check)

    def test_trivy_package_identity_with_refreshed_digests(self):
        comparison = self.docs["advisory-comparison.json"]
        for step in ("before", "after"):
            report = self.docs[f"sample-trivy-{step}.json"]
            sidecar = self.docs[f"sample-trivy-{step}-metadata.json"]
            packages = report["Results"][0]["Packages"]
            wrong = "1" if step == "after" else "1+getpatched1"
            for bad in ([], packages * 2, packages[:1], [packages[0], dict(packages[1], Version=wrong)],
                        [{k: v for k, v in packages[0].items() if k != "Arch"}, packages[1]],
                        [dict(packages[0], ID="sample-bin@" + wrong), packages[1]],
                        [dict(packages[0], Arch="arm64"), packages[1]], [dict(packages[0], Version=wrong), packages[1]]):
                with self.subTest(step=step, bad=bad), patch.dict(report, Results=[dict(Packages=bad)]), \
                        patch.dict(comparison["trivy"][step], sha256=hashed(report)), \
                        patch.dict(comparison["scanner"][step], reportSha256=hashed(report)), \
                        patch.dict(sidecar, reportSha256=hashed(report)):
                    self.assertRaisesRegex(ValueError, "Trivy package inventory", self.check)
            with patch.dict(report, Metadata=dict(ImageID="sha256:" + "7"*64)), \
                    patch.dict(comparison["trivy"][step], sha256=hashed(report)), \
                    patch.dict(comparison["scanner"][step], reportSha256=hashed(report)), \
                    patch.dict(sidecar, reportSha256=hashed(report)):
                self.assertRaisesRegex(ValueError, "Trivy image identity", self.check)

    def test_policy_and_followup_with_refreshed_digests(self):
        policy = self.docs["package-policy.json"]
        pins = self.request["receipt"]["files"]
        for change in (dict(builderPackages=["other"]), dict(sponsorDelayHours=1), dict(packageEcosystem="other")):
            with self.subTest(change=change), patch.dict(policy, change), patch.dict(pins, {"package-policy.json": hashed(policy)}):
                self.assertRaisesRegex(ValueError, "policy", self.check)
        scan = self.docs["sample-getpatched-scan-after.json"]
        link = self.docs["advisory-comparison.json"]["aptToAdvisoryIntegration"]["after"]
        with patch.dict(scan, assessedFollowUpCves=[dict(id="other", regressionTestId="extra")]), \
                patch.dict(link, reportSha256=hashed(scan)):
            self.assertRaisesRegex(ValueError, "follow-up assessment", self.check)

    def test_optional_helpers_must_match_when_reported(self):
        for step, version in (("before", "1"), ("after", "1+getpatched1")):
            scan = self.docs[f"sample-getpatched-scan-{step}.json"]
            link = self.docs["advisory-comparison.json"]["aptToAdvisoryIntegration"][step]
            with self.subTest(step=step), patch.dict(scan["summary"], scannedPackages=2), \
                    patch.dict(scan["scannedPackageVersions"], {"sample-dev": "99"}), patch.dict(link):
                link["reportSha256"] = hashed(scan)
                self.assertRaisesRegex(ValueError, "package version", self.check)
                scan["scannedPackageVersions"]["sample-dev"] = version
                link["reportSha256"] = hashed(scan)
                self.assertEqual(self.check()["status"], "evidence-consistent")
                with patch.dict(scan["findings"][-1], package="sample-dev", version="99"), \
                        patch.dict(scan["summary"], vulnerablePackages=2 if step == "before" else 1):
                    link["reportSha256"] = hashed(scan)
                    self.assertRaisesRegex(ValueError, "package version", self.check)

    def test_advisory_scope_includes_mapped_binaries(self):
        target = dict(advisoryPackages=["a"], advisoryPackagesByCve={"case": ["b"]})
        arches = dict(a="amd64", b="all")
        scan = dict(scannedPackageVersions={"a": "2"}, findings=[])
        status = b"Package: a\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2\n"
        self.assertRaisesRegex(ValueError, "package version", p.check_installed_scope, target, arches, scan, status, "2")
        scan["scannedPackageVersions"]["b"] = "2"
        self.assertRaisesRegex(ValueError, "inventory", p.check_installed_scope, target, arches, scan, status, "2")
        status += b"\nPackage: b\nStatus: install ok installed\nArchitecture: all\nVersion: 2\n"
        p.check_installed_scope(target, arches, scan, status, "2")

    def test_supplied_scanner_summary(self):
        report = self.docs["sample-trivy-after.json"]
        summary = self.docs["advisory-comparison.json"]["trivy"]["after"]
        item = dict(PkgName="sample-bin", InstalledVersion="1", VulnerabilityID="OTHER")
        report["Results"][0]["Vulnerabilities"] = [item]
        def check():
            return p.check_report_packages(raw(report), {"sample-bin": "amd64", "sample-dev": "all"}, "1+getpatched1",
                                           report["Metadata"]["ImageID"], summary, set())
        self.assertRaisesRegex(ValueError, "scanner versions", check)
        summary["findingCount"] = 1
        self.assertRaisesRegex(ValueError, "scanner versions", check)
        item["InstalledVersion"] = "1+getpatched1"
        self.assertEqual(check(), {"OTHER"})

    def test_debian_version_fields(self):
        version = "1:2.3-4+getpatched1"
        self.assertTrue(p.matching_version(dict(Version=version), version))
        self.assertTrue(p.matching_version(dict(Version="2.3", Epoch=1, Release="4+getpatched1"), version))
        self.assertFalse(p.matching_version(dict(Version="2.3", Epoch=2, Release="4+getpatched1"), version))
        self.assertFalse(p.matching_version(dict(Release="4+getpatched1"), version))

    def test_installed_inventories_with_refreshed_digests(self):
        for step in ("before", "after"):
            key = f"sample-getpatched-status-{step}.txt"
            original = self.docs[key]
            scan = self.docs[f"sample-getpatched-scan-{step}.json"]
            link = self.docs["advisory-comparison.json"]["aptToAdvisoryIntegration"][step]
            for bad in (original.replace(b"amd64", b"arm64"), original.replace(b"installed", b"removed"),
                        original.replace(b"Version: 1", b"Version: 9"), original.replace(b"sample-bin", b"other"),
                        original.replace(b"sample-dev", b"other"), original + b"\n" + original):
                with self.subTest(step=step, bad=bad), patch.dict(self.docs, {key: bad}), \
                        patch.dict(scan, statusFileSha256=p.digest(bad)), \
                        patch.dict(link, statusSha256=p.digest(bad), reportSha256=hashed(scan)):
                    self.assertRaisesRegex(ValueError, "installed inventory", self.check)

    def test_verification_only_evidence(self):
        with patch.dict(self.docs, {"package-ci-proof.json": {}}):
            self.assertRaisesRegex(ValueError, "Staging evidence", self.check)
        with patch.dict(self.docs["release-eligibility.json"], reason="target verification checks have not passed"):
            self.assertRaisesRegex(ValueError, "verification-only eligibility", self.check)

    def test_installed_distro_results(self):
        hooks = self.docs["installed-hooks.json"]
        hooks["distroTests"] = ["cpp PASS"]
        self.assertRaisesRegex(ValueError, "distro results", self.check)
        hooks["passed"].append("autopkgtest")
        del hooks["distroTests"]
        self.assertRaisesRegex(ValueError, "distro results", self.check)
        for rows in ([], ["cpp FAIL"], ["cpp PASS", "extra FAIL"], "cpp PASS", ["cpp FAIL\nextra PASS"]):
            with self.subTest(rows=rows), patch.dict(hooks, distroTests=rows):
                self.assertRaisesRegex(ValueError, "distro results", self.check)
        hooks["distroTests"] = ["cpp PASS", "extra PASS (superficial)"]
        self.assertEqual(self.check()["status"], "evidence-consistent")

    def test_candidate_lengths(self):
        candidate = self.docs["release-candidates.json"]
        for group in ("sourceFiles", "provenanceFiles", "packages"):
            record = candidate[group][0]
            for size in (0, -1, True, None):
                with self.subTest(group=group, size=size), patch.dict(record, bytes=size):
                    self.assertRaisesRegex(ValueError, "byte count", self.check)
            with patch.dict(record):
                del record["bytes"]
                self.assertRaisesRegex(ValueError, "byte count", self.check)
        original = next(item for item in candidate["sourceFiles"] if ".orig." in item["name"])
        for item in [original, *candidate["provenanceFiles"]]:
            with patch.dict(item, bytes=item["bytes"]+1):
                self.assertRaisesRegex(ValueError, "byte count", self.check)

    def test_source_descriptor_identity_with_refreshed_digests(self):
        recipe = self.docs["source-provenance.json"]
        build = self.docs["build-provenance.json"]
        for index, name in ((0, "sample_9.dsc"), (0, "other_1.dsc"), (2, "extra.dsc")):
            # The fixture shares descriptor and file entries with the downloaded source list.
            with self.subTest(name=name), patch.dict(recipe["downloadedSources"][index], name=name), \
                    patch.dict(build["downloadedSourceAssets"][index], name=name):
                self.request["receipt"]["files"]["source-provenance.json"] = hashed(recipe)
                for entry in self.docs["release-candidates.json"]["provenanceFiles"]:
                    doc = self.docs[entry["name"]]
                    entry.update(sha256=hashed(doc), bytes=len(raw(doc)))
                self.assertRaisesRegex(ValueError, "reviewed package or baseline", self.check)

    def test_source_and_release_serial_drift_with_updated_document_hashes(self):
        build = self.docs["build-provenance.json"]
        for item, change, reason in [(build, dict(releaseSerial=99), "Release serial"),
                                     (build, dict(archiveSnapshot="different"), "client environment"),
                                     (build, dict(baseImage="different"), "client environment"),
                                     (build["downloadedSourceAssets"][0], dict(sha256="9"*64), "Source asset"),
                                     (build["downloadedSourceAssets"][1], dict(bytes=1025), "Source asset")]:
            with self.subTest(change=change), patch.dict(item,change):
                self.docs["release-candidates.json"]["provenanceFiles"][1].update(sha256=hashed(build), bytes=len(raw(build)))
                self.assertRaisesRegex(ValueError,reason,self.check)
        recipe = self.docs["source-provenance.json"]
        with self.assertRaisesRegex(ValueError, "Source asset"):
            p.check_sources(recipe,build,dict(vendorSourceAssets={}, baselineVersion="1", distribution="Ubuntu"),
                            self.request["binding"])

    def test_patch_order_and_manifest_digest(self):
        recipe, policy = (self.docs[k + ".json"] for k in ("source-provenance", "package-policy"))
        with patch.dict(recipe, recipeManifestSha256=None):
            self.assertRaisesRegex(ValueError, "recipe digests", p.check_patch_order,recipe,policy)
        with patch.dict(policy, patches=["other"]):
            self.assertRaisesRegex(ValueError, "patch order", p.check_patch_order,recipe,policy)
        with patch.dict(policy, buildPatches=["extra"]):
            self.assertRaisesRegex(ValueError, "patch order", p.check_patch_order,recipe,policy)

    def test_existing_catalogue_requires_exact_bytes(self):
        trusted = self.policy.read_bytes() + b"\n"
        real_read = p.read
        def read(path, limit):
            return trusted if path == ROOT / "packages.json" else real_read(path, limit)
        with patch.object(p, "read", side_effect=read):
            self.assertRaisesRegex(ValueError, "trusted catalogue", self.check)

    def test_existing_followup_cannot_be_removed(self):
        trusted = json.loads(self.policy.read_bytes())
        target = trusted["packages"]["sample"]["targets"]["ubuntu-focal-amd64"]
        target["followUpAssessments"] = {"CVE-2025-99999": {"regressionTestId": "mandatory"}}
        real_read = p.read
        def read(path, limit):
            return raw(trusted) if path == ROOT / "packages.json" else real_read(path, limit)
        with patch.object(p, "read", side_effect=read):
            self.assertRaisesRegex(ValueError, "trusted catalogue", self.check)

    def test_ci_retargeting_and_closing_recheck(self):
        run = self.api["actions/runs/3"]
        for side in ("base", "head"):
            with patch.dict(run["pull_requests"][0][side], ref="other"):
                self.assertRaisesRegex(ValueError, "CI run", self.check)
        artifact = self.api["actions/runs/3/artifacts?per_page=100"]["artifacts"][0]
        for record, changes, message in (
            (self.api["branches/getpatched%2Ffocal"], dict(commit=dict(sha="0"*40)), "Protected branch"),
            (self.api["branches/main"], dict(protected=False), "Protected branch"),
            (artifact, dict(expired=True), "Stale package"),
        ):
            def moved(url):
                if "/jobs?" in url:
                    record.update(changes)
                return self.get(url)
            with patch.dict(record):
                self.assertRaisesRegex(ValueError, message, self.check, moved)

    def test_pr_or_run_changed(self):
        for obj, changes in [
            (self.api["pulls/2"], dict(draft=False)),
            (self.api["branches/main"], dict(protected=False)),
            (self.api["git/commits/" + "c"*40]["tree"], dict(sha="0"*40)),
            (self.api["actions/runs/3"], dict(run_attempt=2)),
            (self.api["actions/runs/3/artifacts?per_page=100"]["artifacts"][0], dict(expired=True)),
            (self.api["actions/runs/3/attempts/1/jobs?per_page=100"]["jobs"][2], dict(conclusion="skipped")),
        ]:
            with self.subTest(change=changes), patch.dict(obj, changes):
                self.assertRaises(ValueError, self.check)
        def changed(url):
            if "commits/" in url:
                self.api["pulls/2"] = dict(self.api["pulls/2"], draft=False)
            return self.get(url)
        self.assertRaisesRegex(ValueError, "Draft", self.check, changed)
