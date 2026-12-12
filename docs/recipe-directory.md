# Public recipe directory

[Refresh public recipe directory](https://github.com/getpatched/platform/actions/workflows/recipe-directory.yml) runs on a four-hour schedule, after a successful main-branch snapshot workflow and on manual dispatch. The main-branch job reads public Git trees and verifies the pinned archive key, both Release signatures, binary and source indexes and exact configured package sets. GitHub schedules can be delayed. To refresh immediately, dispatch this workflow on main.

Only that workflow can replace the website directory in `website/recipe-directory-v1.json` through GitHub OIDC. It has no release or signing authority. A missing target, bad index or stale write stops the update. Keep retired targets in history where possible. If a target is removed upstream, review its exact `source/target-id` entry in `site/recipe-removals.json` through a Platform PR before omitting it. Remove that exception when reinstating the target. The site uses the last successful refresh, or the bundled files if storage is unavailable. The `x-getpatched-directory-run` response header on `/recipes.json` identifies the live refresh. Verified rows link to the public check for the exact version. Index presence alone does not qualify a new recipe or prove a sponsor transition.

## Updating the bundled fallback

Run `python3 -B scripts/recipe_directory.py` from Platform with Git and an authenticated GitHub CLI. Review the diff of `site/recipes.json` in a pull request. Run with `--check` to detect drift without writing. Refresh after adding a repository, updating a recipe or changing a maintained branch. This is a reviewed snapshot. There is no browser dependency on GitHub API access.

The generator enumerates public `getpatched/packaging-*` repositories, reads only the default branch and the distribution branches named in `packages.json`, and never executes package code. Branch-specific targets win over copies on other branches. The generator checks each selected file’s SHA-256 and its declared target and source-version constraints. Package CI tests actual patch application during the build. A failed refresh leaves the previous snapshot in place. Review retirements in `RETIRED` before refreshing. The Trixie c-ares target remains historical because Debian already superseded it.

## Reading the site

- The verified catalogue supplies availability, verification evidence and access policy. A recipe with the same package, target, version and ordered patch hashes is shown once. A different patch revision gets a separate development row.
- Development rows link to the recipe, distribution pin, patches, metadata, CI workflow and run history. Package CI alone never grants production eligibility.
- Baselines are unpatched rebuilds. History includes retired targets and other patch file digests from the scanned metadata. History does not enumerate every past Git commit, legacy source trees or unmerged PRs.
- OS and architecture describe the target userspace. Builds share the runner kernel. A kernel ABI claim would require its own configuration and tests.

The [release runbook](operations-runbook.md) covers separate release gates. Changing the directory never authorizes a release, alters a target policy or publishes an APT index.
