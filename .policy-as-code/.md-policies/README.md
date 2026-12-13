# .md-policies

The other two directories hold policies a machine decides: `.semgrep` matches source code, `.conftest`
evaluates config documents. Both give a yes or no answer with no judgement involved.

This directory is for the policies that resist that treatment: the ones an agent has to weigh rather than match.
One markdown file per policy. An agent reads each file as guidance during review.

A policy here can have a mechanical part: a table or a list that the code must agree with. The CI job
`md-policies` (`.github/workflows/md-policies.yml`) runs `scripts/md-policies.mjs` on each PR, and that script
checks each mechanical part against the code. The job fails when one of them does not hold. Run it locally with
`npm run md-policies`.

| Policy | Mechanical part checked in CI |
|---|---|
| [`provider-parity.md`](./provider-parity.md) | The twin table: each `gcp-*` op in `src/ops.ts` has a `host-*` twin, or a written reason. |

A new policy with a mechanical part adds its check to `scripts/md-policies.mjs` and a row to this table. A policy
that turns out to be fully mechanically checkable belongs in `.semgrep` or `.conftest` instead.
