# agency-orchestrator.doubleyoup.com — agent working guide

The agency-side Cloudflare Worker of doubleyoup. Each agency forks this repo and deploys the Worker into its own Cloudflare account. Read `README.md` first.

## ⚠️ READ FIRST — one Worker for every agency

doubleyoup is a hosting platform for the WordPress sites of many agencies. Hundreds of agencies will run this same Worker. Every change must work for an agency that does not exist yet.

- **Do not hard-code an agency or a cell.** Code, config defaults and `wrangler.toml` must not contain the account ID, zone, domain, GCP project, region, VM name or IP address of one agency. Read these values from the agency's own Worker variables and secrets. Test fixtures can use example values.
- **Do not change one agency's fork by hand.** Put the fix in this repo. An agency gets the fix when its fork takes the change.
- **Every cell gets the same releases, through three channels:** `alpha` first (the platform's own test cell), then `beta` (partner agencies) after the release works on alpha, then `stable` (every other agency) after it works on beta.
- **The agency owns its infrastructure.** This Worker acts with the agency's own credentials. The platform holds no account in the agency's Cloudflare or Google Cloud.

## Policy exceptions (semgrep)

The `policy` check runs the base branch's rules against the PR head (`scripts/policy-gate.sh`). Its scan ignores inline `nosemgrep` comments (`--disable-nosem`), so a comment in the PR does not skip a finding there.

- **First change the code so the rule passes.**
- If that is not possible, stop with a decision point and give the exception line that the gate printed (`<rule id> <path> <sha256 of the matched text>`).
- An exception needs a `nosemgrep: <rule id> -- <reason>` comment on the line (it holds the reason, and the local `npm run semgrep:policy` honours it) and the gate's line in `.policy-as-code/semgrep-exceptions.txt`. That line must be on the base branch first: the gate reads the file from the base branch. An edit of the matched text, a copy of it or a move to another file needs a new line.
- Only a same-repo `dev` into `main` release PR reads its own exceptions file. The gate prints the lines that are new in the release.
