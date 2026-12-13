# Public release artwork

The [media library](https://getpatched.dev/media) offers editorial downloads. No job posts to a social account. The separate [manual renderer](https://github.com/getpatched/art) also supports unreleased recipes and labels them accordingly.

## Paths

Append `/social/{theme}/{file}` to one of these paths. Themes are `light` and `dark`. Files are `x.png`, `facebook.png`, `square.png`, `instagram.png`, `tiktok.png` and `kit.zip`. The Facebook layout also fits LinkedIn previews. TikTok output is a static photo. Use `?theme=dark` on the HTML page to choose the dark Open Graph and X image. Light is the default. Unversioned file URLs follow the latest verified release. Library downloads and preview images include `?v={key}` to prevent mixing captions and artwork from different releases. A stale key returns 404 after cache expiry.

| Scope | Example |
| --- | --- |
| All public builds for a CVE | `/vulnerabilities/CVE-2026-53584` |
| All public builds for one source | `/packages/libgit2` |
| One patch in that source | `/packages/libgit2/patches/cve-2026-53584-focal` |
| Exact patch and userspace | `/packages/libgit2/patches/cve-2026-53584-focal/ubuntu-focal-amd64` |

For example, [download a dark X card](https://getpatched.dev/vulnerabilities/CVE-2026-53584/social/dark/x.png) or [a light kit](https://getpatched.dev/packages/libgit2/social/light/kit.zip). Older unambiguous `/patches/{slug}` pages retain their existing records and use the package-qualified preview. The [JSON directory](https://getpatched.dev/api/media) lists public records, builds, patch digests, workflow run IDs, captions and ready themes. The render job reads public candidates separately at `/api/media?render=1`. Candidates still need release commit verification. Only records with a stored kit appear in the library and on the new package pages. Each ZIP contains PNGs, alt text, three draft captions and `evidence.json`. Review claims, links, cropping and channel limits before sharing.

## Operation

[Refresh public media](../.github/workflows/social-media.yml) follows successful directory and Worker deployment runs on main. GitHub limits the depth of chained workflows. Releases at that limit can wait for the next successful scheduled directory refresh (scheduled every four hours). Manual dispatch reconciles missing kits. It cannot stage, sign or publish APT content. A release must have a matching signed index observation, active public snapshot, complete public release, successful release checks and matching policy and version. Sponsor-period records are excluded. The common evidence checks enforce any required delay. A deadline alone does not publish an image.

[Media grouping](../worker/src/media.js) joins package and target to the active build. Each CVE references its matching source-scoped patches. Counts deduplicate builds by source and target. [Rendering](../scripts/render-social.mjs) checks the selected patch IDs and bytes against the exact release commit, independent of later recipe branch updates. A read-only job executes the pinned GetPatched artwork code. Only the separate upload job requests a short-lived `getpatched-social-media` identity. Its Worker route rechecks the current record key and restricts writes to the website media prefix. A ZIP is written once per record digest and theme. PNGs use ranges of that ZIP. Stale keys drop out of discovery. Public responses can be cached for one minute and external social networks may retain previews longer.

If data is missing, check the last [directory refresh](../.github/workflows/recipe-directory.yml), active public evidence, pinned source files and workflow run. Re-run the media workflow after the cause is resolved. Existing kits are skipped. A record that fails release verification or rendering is logged. Other verified kits can still upload and the run reports failure until the problem is resolved. To update the renderer, review and pin the same art commit in the workflow and `worker/src/media.js`. Changes to group content or the renderer create new keys. Use `node --test worker/test/*.test.js` for local checks. Never remove a signing, review or sponsor check to produce artwork.
