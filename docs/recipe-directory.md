# Public recipe directory

[Refresh public recipe directory](https://github.com/getpatched/platform/actions/workflows/recipe-directory.yml) runs on a four-hour schedule, after a successful main-branch snapshot workflow and on manual dispatch. The main-branch job reads public Git trees and verifies the pinned archive key, both Release signatures, binary and source indexes and exact configured package sets. GitHub schedules can be delayed. To refresh immediately, dispatch this workflow on main.

Only that workflow can replace the website directory in `website/recipe-directory-v1.json` through GitHub OIDC. It has no release or signing authority. A missing target, bad index or stale write stops the update. Keep retired targets in history where possible. If a target is removed upstream or a maintained branch must revert to the default branch, review its exact `source/target-id` entry in `site/recipe-removals.json` through a Platform PR before omitting it. Remove that exception when reinstating the target. The site uses the last successful refresh, or the bundled files if storage is unavailable. The `x-getpatched-directory-run` response header on `/recipes.json` identifies the live refresh. Verified rows link to the public check for the exact version. Index presence alone does not qualify a new recipe or prove a sponsor transition.

## Package template

The reserved repository `getpatched/packaging-template` is excluded before fetching. A fresh copy of the starter is excluded only when its default branch contains the exact v1 marker at `.getpatched-template`, has no root manifest, has no separate maintained target branch and its source is absent from both Platform policy and the bundled directory. Add the complete recipe and remove the marker in the same reviewed change before creating maintained branches. A present manifest always goes through normal validation in a package repo. The Worker still rejects unreviewed target removals from the previous live directory.

## Retiring a final target

This procedure applies only to patched targets outside the verified catalogue. Keep baseline and verified records unchanged until a separate reviewed migration covers their history, release policy and display rules. Empty retired rows cannot represent unpatched baselines. Verified catalogue entries require a matching recipe.

Keep the public repository, its final valid manifest, target file, patch metadata and maintained branch available for history. Before retirement, remove any pending release requests and review release policy separately. Add the exact source and target pair to `RETIRED` in the generator through a Platform PR. Regenerate the bundled snapshot, check its history entry and run the directory tests. Keep at least one declared target in the package manifest. The removal exception alone cannot turn an empty manifest into a valid archive.

## Updating the bundled fallback

Run `python3 -B scripts/recipe_directory.py` from Platform with Git and an authenticated GitHub CLI. Review the diff of `site/recipes.json` in a pull request. Run with `--check` to detect drift without writing. Refresh after adding a repository, updating a recipe or changing a maintained branch. This is a reviewed snapshot. There is no browser dependency on GitHub API access.

The generator enumerates public `getpatched/packaging-*` repositories, reads only the default branch and the distribution branches named in `packages.json`, and never executes package code. Branch-specific targets win over copies on other branches. The generator checks each selected file’s SHA-256 and its declared target and source-version constraints. Package CI tests actual patch application during the build. A failed refresh leaves the previous snapshot in place. Review retirements in `RETIRED` before refreshing. The Trixie c-ares target remains historical because Debian already superseded it.

## Reading the site

- The verified catalogue supplies availability, verification evidence and access policy. A recipe with the same package, target, version and ordered patch hashes is shown once. A different patch revision gets a separate development row.
- Development rows link to the recipe, distribution pin, patches, metadata, CI workflow and run history. Package CI alone never grants production eligibility.
- Baselines are unpatched rebuilds. History includes retired targets and other patch file digests from the scanned metadata. History does not enumerate every past Git commit, legacy source trees or unmerged PRs.
- OS and architecture describe the target userspace. Builds share the runner kernel. A kernel ABI claim would require its own configuration and tests.

The [release runbook](operations-runbook.md) covers separate release gates. Changing the directory never authorizes a release, alters a target policy or publishes an APT index.

## Recovery

If a stored record is corrupt, reads fall back to bundled data. A record without readable rows can block the next refresh. Do not delete the object or overwrite it blindly. Retain the corrupt object's ETag, stop concurrent refresh jobs, and recover the last known successful directory from a verified operator copy if available. Compare the source and target list against the last successful run, the bundled fallback, current public trees and the reviewed removals. Check the policy digest, run ID and attempt. Restore only that website object with a conditional write matching the corrupt ETag after independent review and operator approval. If there is no verified copy, review a fresh generation and a new website key version in a Platform PR before switching the reader and writer together. Check the deployed fallback, dispatch a fresh main-branch refresh, then check both public JSON routes and the run header. Recovery never requires a change to release objects, signing or snapshot pointers.
