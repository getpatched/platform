# Hold Worker deployment until the legacy sponsor window is reconciled

Merging the Worker source automatically deploys it. Keep this change in draft until [Platform 369](https://github.com/getpatched/platform/pull/369) has shipped and the following checks pass.

1. Run the signed snapshot workflow in inventory mode with `check_libxml2_public=true`. The [Focal libxml2 record](../evidence/production-apt-libxml2-sponsor-window-20261207.json) was published to sponsors on 7 December 2026 at 07:11:05.031 UTC. The earliest public deadline is 14 December at 07:11:05.031 UTC. Preserve this clock.
2. After the deadline, require the [public promotion check](operations-runbook.md) to verify release timestamps, both staged binary hashes, signed public indexes and source retrieval. Confirm both active snapshots are healthy. A deadline alone is insufficient.
3. Confirm there are no other legacy sponsor or prepared releases awaiting first publication, including pending sponsor clocks. Compare active early inventory with the protected release records. Resolve discrepancies before deployment. An unverified entry would make the entire early snapshot unavailable.
4. If any check fails, keep the existing Worker. Obtain operator approval for exact-candidate revalidation or a new release serial. Do not edit historical state, override the evidence flag, reset a clock or waive a check.
5. After review and normal merge, verify the Worker deployment, public clean-client runs and protected inventory again. Active sponsor access testing remains deferred until a test account exists.
