# agency-orchestrator.doubleyoup.com

The **agency-side glue** for the doubleyoup agency-cloud pivot — a Cloudflare
Worker that each agency deploys into **their own** Cloudflare account (pulled
from our GitHub, so we never need write access to their account).

This is thin, always-on glue. It does **not** run heavy jobs. The platform
orchestrator runs the long jobs and sends this Worker one signed job per action.
The Worker acts with the agency's own credentials.

## Scope

The Worker does three things.

1. It validates each service credential the agency connected (Google Cloud, S3,
   Stripe, R2 provisioning, Cloudflare DNS and the AI provider keys) with a
   **real authenticated call** to each provider, returning a specific,
   actionable error for anything that's wrong.
2. It talks back to our control-plane app over **Direction-A OAuth2** (a
   short-lived access token minted from the agency's client credentials) to
   prove the round-trip and signal onboarding complete.
3. It runs signed Direction-B jobs (`POST /actuate`). With these jobs it builds
   and tears down the agency's cell in the agency's own Google Cloud project. It
   also manages DNS, tunnels, cache, WAF, custom hostnames, Workers routes, R2
   media, the branded-media `HOSTMAP`, the edge session gate and Cloud Run
   services in the agency's own accounts.

## How the credentials live

Every credential is a **Cloudflare secret in the agency's own account**. This
Worker never persists them anywhere else and we never hold them. See
`wrangler.toml` (header comment) and `.dev.vars.example` for the full list.

| Name | Type | Purpose |
| --- | --- | --- |
| `APP_BASE_URL` | var | our control-plane app base, e.g. `https://hosting.aireply.ai` |
| `DY_CLIENT_ID` / `DY_CLIENT_SECRET` | secrets | Direction-A OAuth2 client credentials issued by our app at onboarding. This Worker sends `DY_CLIENT_SECRET` to our app's `/oauth/token` on every token exchange, so our app sees it in transit (it stores only a hash). `DY_CLIENT_SECRET` is also the root of your session gate's minter caller key. That key stops the OTHER scripts in your Cloudflare account from minting session ID tokens; it does not hide anything from our app. **After you change `DY_CLIENT_SECRET`, have the platform deploy the gate of each of your cells at once** (orchestrator: `npm run cell-session-path -- gate --cell <cell> --apply`): until then, every session on that cell answers 503. `/validate` reports whether each deployed gate carries the current key (`cfDns.workersScope.gateCallerKeys`) |
| `GCP_SERVICE_ACCOUNT_KEY` | secret | the entire Google Cloud service-account JSON |
| `S3_ACCESS_KEY_ID` / `S3_SECRET_ACCESS_KEY` / `S3_REGION` / `S3_BUCKET` | secrets | object-store (backup) credentials — **Cloudflare R2 recommended**, or AWS S3 (region defaults to `us-east-1`; use `auto` for R2) |
| `S3_BACKUP_BUCKET` | secret (optional) | a SECOND bucket, used by **Tier-1 (restic) only**. Leave it unset and both backup tiers share `S3_BUCKET` (the existing behaviour). Set it when `S3_BUCKET` carries an object-lock / retention policy: restic needs **delete** (it removes its own per-run lock object, and `forget`/`prune` retention is implemented entirely by deleting), so point this at an **unlocked** bucket. Same credential covers both buckets |
| `S3_ENDPOINT` | secret (optional) | set for Cloudflare R2 (recommended) or another S3-compatible store (MinIO/Wasabi); uses path-style addressing. When set, `/validate` proves the credential can actually **write** the bucket with an object **PUT** probe (no bucket list, best-effort deleted after), so a normally-scoped R2 Object Read&Write key — which is denied bucket-level `ListObjectsV2` — still validates green, while a read-only key or a non-S3 endpoint is correctly caught |
| `STRIPE_SECRET_KEY` | secret | the agency's Stripe secret key |
| `R2_PROVISION_API_TOKEN` | secret | Cloudflare **account-owned** token (Manage Account → Account API Tokens in their account) with Workers R2 Storage: Edit + Account API Tokens: Edit — creates per-site media buckets + mints per-site keys. Must NOT be a My Profile → API Tokens (user) token — those fail the account-scoped check |
| `CF_DNS_API_TOKEN` | secret | Cloudflare API token with **Zone:DNS:Edit + Zone:Read + Zone:Cache Purge + Zone → Cache Rules: Edit + "Zone WAF Write"** (the WAF permission is listed as Zone → WAF → Edit in the API-token editor) on the agency zone(s) the platform may manage — used by the Direction-B `dns-record-upsert` (create/update DNS records; an optional `expect` guard refuses the write when the record changed since the app's preview; a guarded write holds a short lease on its zone + type + name in the existing `NONCE_STORE` Durable Object, so two confirmed changes to one record cannot overwrite each other), `dns-record-get` (read-only: the records at one name, for the app's preview diff and its check after a change), `cache-purge` (purge a zone's cache), `cache-rule-upsert` (the "edge page cache" Cache Rules for the zone's WordPress sites — its `*-production.<zone>` routing hosts plus the customer domains onboarded onto the zone as Cloudflare-for-SaaS custom hostnames, never the zone apex, your other in-zone hosts or a `media.*` host — the Worker builds the rules itself; the platform sends only a host suffix, a TTL and on/off) and `waf-rule-upsert` (the edge-defense baseline: five WAF custom rules — block RU/CN/KP, block the WordPress admin/login surface from outside AU/US/GB/NZ/FR/IE/TH/ID/VN/PH/IN, managed-challenge the rest of the login surface, managed-challenge the front end from outside that list except verified search crawlers and verified AI Assistant and AI Search bots (by Cloudflare's verified category, never by user agent), your zone's infrastructure hosts, `*-media.<zone>` hosts and up to 5 optional per-zone `frontendGeoExemptions` (`{ host, cookie }`: an in-zone host is not challenged when the request carries that cookie name; a cookie test is a noise filter, not authentication, because any client can send the cookie), and skip the Managed Ruleset for every request to your cell-agent hosts — plus, only when the operator asks for it, the Cloudflare Managed Ruleset on a Pro or higher zone, touching only the execute rule this Worker created (a rollback disables it, never deletes it); it refuses, changing nothing, when your zone's plan has no room for the rules) actuators (`POST /actuate`) so the platform manages your zones **through this Worker**, never with direct access. Both rule ops build their rules in this Worker — the platform never sends an expression, an action or a country list (for `waf-rule-upsert` it sends only hosts inside your zone and the optional `frontendGeoExemptions` list, which the Worker checks; `waf-edge-sync` carries the same list inside its `baseline` and builds the same front-end rule; it may also carry `platformCheckIps`, 1-8 public single IPs of the platform's own site-move checks, which every Under Attack rule it builds lets through; and `rateLimitExemptHosts`, 1-10 hosts in your zone (or in its `customHostnames` list) that only the rate-limit rules and the probe-path rule skip, so they stay under the geo challenge; a `block` or `challenge` entry may also carry `queries`, 1-20 query substrings the ban needs, and `countriesNotIn`, 1-50 country codes the ban spares — a ban narrowing, never a country ban on its own). Both WAF ops also read the metadata of your account's IP lists before they write a rule, so the token needs at least **Account → Account Filter Lists → Read** (Edit also grants the read) — see [wp-admin exceptions](#wp-admin-exceptions-agency-orchestrator176). A `waf-edge-sync` job that carries `lists` also needs **Account → Account Filter Lists → Edit** (it creates, empties and fills the two app lists); without it the op returns `token-scope-missing` and writes nothing. See [Account IP lists](#account-ip-lists-waf-edge-sync-lists). The login gate and the wp-admin geo block let `admin-ajax.php` and the core `password-strength-meter(.min).js` static files through (exact paths only); an agency fork picks up a change to these rule texts with GitHub **Sync fork** and a redeploy, after which the existing `waf-rule-upsert` reconcile replaces the live expression, with no hand step. `/validate` probes it read-only (zone list, plus a Cache Rules read probe and a WAF read probe); the edit + purge scopes are exercised on first use For branded media (hub#133) the same token also needs **Zone → SSL and Certificates → Edit** (the custom hostname), **Zone → Workers Routes → Edit** (the media route) and **Account → Workers KV Storage → Edit** (the `HOSTMAP` entry); `/validate` probes each read-only and names every missing one in `cfDns.brandedMedia` (advisory: it does not turn `cfDns` red). See [Branded media ops](#branded-media-ops). For the `tracking-param-rule-upsert` op (hub#747) the token also needs **Zone → Transform Rules → Edit**: the Worker builds three Transform Rules for your zone's WordPress sites (strip the 34 tracking parameters such as `utm_*`, `gclid` and `fbclid` before the cache lookup; for verified bots also strip `add-to-cart`; put the original query back on a redirect's `Location`). The platform sends only the host suffix, up to 50 opted-out hosts (in your zone or a custom hostname), on/off and `onlyIfPresent`, never a parameter name or an expression. The op refuses, changing nothing, when your plan's Transform Rules allowance per phase (free 10, pro 25, business 50, enterprise 300) has no room. `/validate` probes both phases read-only (`Transform Rules:` in the `cfDns` detail, advisory). For the read-only `zone-cache-stats` op (doubleyoup#789) the token also needs **Zone → Analytics → Read** on every selected zone; `/validate` reports it in `cfDns.analytics` (advisory: it does not turn `cfDns` red) |
| `CF_CUSTOM_HOSTNAME_ZONE` | secret | hub#46 customer domains: the NAME of the agency zone that holds your customers' Cloudflare-for-SaaS custom hostnames (e.g. `example.com`, the zone of your `host.` CNAME target). The `custom-hostname-upsert` / `-get` / `-delete` ops act on this zone only; a signed job names a hostname, never a zone. They use `CF_DNS_API_TOKEN`, which then also needs **Zone → SSL and Certificates → Edit** on this zone. Set it as a secret (not a plain variable) so a redeploy keeps it. `/validate` reports, read-only, whether the token can read the zone's custom hostnames and which fallback origin the zone has (`cfDns.customHostnames`) |
| `MEDIA_WORKER_SCRIPT` | var (optional) | hub#133: the script name of your media Worker. `worker-route-upsert` points every media route at this script; a signed job can never name a script. Default `doubleyoup-media` |
| `MEDIA_ACCOUNT_ID` | var (optional) | hub#133: the Cloudflare account id (32 hex characters) of your media Worker and its `HOSTMAP` namespace. The `media-hostmap-*` ops and the `/validate` KV probe use only this account. Unset: they use the ONLY account `CF_DNS_API_TOKEN` sees; a token that sees two or more accounts is refused, never guessed. Set it when one token covers zones of several accounts |
| `MEDIA_HOSTMAP_KV_ID` | var (optional) | hub#133: the id (32 hex characters) of the Workers KV namespace your media Worker binds as `HOSTMAP`. The `media-hostmap-*` ops write only to this namespace. Unset: the Worker uses the namespace titled `HOSTMAP` in the media account (`/validate` reports `hostmapNamespace: found` or `missing`) |
| `DY_WORKER_NAME` | secret | this Worker's own script name, as the Cloudflare dashboard shows it (e.g. `my-agency-orchestrator`). It can differ from `name` in your fork's `wrangler.toml`. The `edge-gate-deploy` op binds your cell's session gate to this Worker's `SessionGateMinter` entrypoint by this name, and refuses while it is unset. Not secret, but set it as a secret so a redeploy keeps it. `/validate` reports whether it is set (`cfDns.workersScope.workerName`) |
| `ANTHROPIC_API_KEY` / `OPENROUTER_API_KEY` / `OPENAI_API_KEY` | secrets | AI provider keys — set at least one (`OPENAI_API_KEY` also covers Codex) |
| `DY_SIGNING_PUBLIC_KEY` | secret | your account's ed25519 public key (SPKI PEM) from onboarding. `/actuate` checks each job with it. Unset, `/actuate` refuses every job |
| `DY_SETUP_SECRET` | secret | agency-orchestrator#79: a secret you choose, at least 32 characters (for example `openssl rand -hex 32`). `POST /validate`, `GET /whoami` and `POST /complete` answer only a request with `Authorization: Bearer <DY_SETUP_SECRET>` or a signed control-plane job (header `X-DY-Dispatch-Proof`: base64 of the `{job, signature}` that `/actuate` takes; its nonce is spent). Any other request gets 401 before the Worker calls out. Type the value on the setup page (`GET /`) to use **Check my setup**. Unset, only a signed job is accepted. Proven requests to the three routes share a limit of 30 a minute per Worker (429 above it) |
| `CELL_AGENT_URL` / `CELL_AGENT_TOKEN` | secrets | your **web-node** cell-agent base URL and bearer token. The `wp-cli`, `db-export` and `db-import` ops post to its `/exec` endpoint. The pair serves one cell only. `provision-ssh-keys` does not use it: see [SSH keys](#ssh-keys-provision-ssh-keys) |
| `SOFTWARE_INVENTORY_CREDENTIALS` | secret (optional) | app#236: the bearers of the read-only `software-inventory-get` op, one JSON value: `{ "agents": { "<agent host>": "<bearer>" }, "relayTargets": { "<relay agent host>": { "<private IPv4>": "<target bearer>" } } }`. Each cell's web agent has its own entry, and a private node (the data node) has its own bearer under its own cell's relay only. A host or target with no entry is refused before any request; the op never uses `CELL_AGENT_URL` / `CELL_AGENT_TOKEN`. See [Software inventory](#software-inventory-software-inventory-get) |
| `CELL_FILE_AGENT_URL` / `CELL_FILE_AGENT_TOKEN` | secrets (optional) | a fallback file-node agent for `r2-site-key-install`. A current job names its own agent, and the job's pair wins, so most agencies do not set them. Set both or neither |
| `R2_EXPECTED_ACCOUNT_ID` | var (optional) | the Cloudflare account id that `R2_PROVISION_API_TOKEN` must belong to. When set, the `r2-media-*` and `r2-site-key-*` ops refuse any other account, and the media store ops (`media-*`, `/media/*`) use it as the account without a `GET /accounts` call and verify the token under it |
| `MEDIA_SITE_SECRET` | secret | hub#222: at least 32 characters (for example `openssl rand -hex 32`). The root of every site's media credential for `POST /media/*`, see [Media soft delete](#media-soft-delete). Changing it invalidates every site's credential until `media-site-credential-install` runs again |

## SSH keys (`provision-ssh-keys`)

One `provision-ssh-keys` job declares the **full** key set of one site. The site's gateway serves both
logins from that one declaration: the live login `site_<slug>` and the staging login `stg_<slug>`. There
is no separate staging key op. An empty set revokes every key.

**Which gateway.** The signed job names the gateway cell-agent of the site's own cell: `gatewayAgentUrl`
(exactly `https://<lowercase host>`, no IP literal) and `gatewayAgentToken` (64 lowercase hex). The
orchestrator reads both from its cell registry (orchestrator#88), and app checks that the URL is a gateway
host of the site's own cell before it signs. So an agency with several cells needs **no Worker secret and
no manual step per cell or per site** for SSH keys. The Worker posts the keys only to the pair in the job:
a job without the pair is refused with no call, and it never falls back to `CELL_AGENT_URL` (the web
node). A redirect is refused, the reply is read up to 64 KiB, and no answer or detail repeats the token.

**Generation fence.** The job carries app's push number, `generation` (required). The Worker relays
`{slug, authorizedKeys, generation, uid?}` to the gateway's `/provision-ssh-keys`. Its answer:

- `{ok: true, slug, count, generation, transportRevocationsEnforced: true}`: the gateway wrote this push
  and closed the open SSH transports of every removed key. The Worker returns this only when the gateway's
  echo equals the job's `generation`, `count` equals the size of the set and `transportRevocationsEnforced`
  is the literal `true`. It relays the `true` in its result.
- `{ok: true, slug, count, superseded: true}`: a newer set was already in place and nothing was written.
  app reads this as not confirmed. This answer never carries `transportRevocationsEnforced`; one that does
  is contradictory and becomes `ok: false`.
- `{ok: false, detail}`: everything else, including a gateway that answers without an echo (older than
  the fence) or with another push's number. An exact echo with `transportRevocationsEnforced` absent,
  `false` or not a boolean is also `ok: false`: the echo alone proves the keys were published, not that
  open SSH transports were closed (doubleyoup#726), so an older gateway cannot confirm a revocation. A
  revocation is never reported as done without both. The detail is bounded and never repeats the
  gateway's value or the token.

**Deployment prerequisites.** The gateway must run a cell bundle whose cell-agent echoes `generation`
(infra#142 / orchestrator#88) and `transportRevocationsEnforced` (infra#740). The orchestrator must sign the gateway pair (orchestrator#88) and app must
accept and bind it (app#239). Until app signs the pair, every key push from that app fails closed with
"names no gateway cell-agent" instead of reaching the wrong node.

## Where setup instructions live

The full, step-by-step setup — how to generate each credential and add it as a
secret — lives in the **doubleyoup onboarding wizard** (in the app), not here, so
it stays one central, instantly-updatable source of truth. Open the app's
`/onboarding` and follow the wizard.

The Worker's own root URL (`GET /`) is a **thin landing page**: a short intro, a
link into the onboarding wizard, and one genuinely-standalone feature — a live
**Check my setup** self-check button that tests this Worker's own secrets without
needing an app login (it calls `POST /validate` with the setup secret you type
in, and shows a green ✓ / red ✗ per credential; secret values are never shown).
Set `DY_SETUP_SECRET` first: without it the button gets a 401.

## Deploy (no terminal needed)

Deploy the Worker into **your** Cloudflare account via **Cloudflare Workers
Builds**:

1. **Fork this repo into your own GitHub account** (the **Fork** button, top
   right). Cloudflare Workers Builds connects through the Cloudflare GitHub App,
   which you can only install on a repo you own — so you connect it to *your
   fork*, not to this upstream repo.
2. In the Cloudflare dashboard → **Workers & Pages** → **Create** → **Connect to
   Git**, pick **your fork**, and let Cloudflare build & deploy it. Every push to
   your fork's `main` re-deploys automatically. (`APP_BASE_URL` is already set in
   `wrangler.toml` and points at our app.)
3. Add your secrets via the onboarding wizard's instructions, then open the
   Worker's root URL and press **Check my setup** until every item is green.

### Keeping your Worker up to date

Your fork does **not** update on its own — it drifts behind this upstream repo
until you sync it, so you would miss our fixes and new capabilities. To pull the
latest: open your fork on GitHub, and on the `main` branch use **Sync fork →
Update branch**. That fast-forwards your fork to our latest `main`, which triggers
your Workers Build to redeploy. Your Cloudflare **secrets live on the Worker, not
in the repo**, so a sync never touches them. Re-run **Check my setup** afterwards.

A Worker connected to this repo directly (no fork) redeploys on every merge to
`main`. If the repo moves or is renamed, Workers Builds can lose the connection.
Then reconnect it in the Cloudflare dashboard (**Workers & Pages** → the Worker →
**Settings** → **Build**), and check that the Cloudflare GitHub App can access the
repo in its new owner. After a redeploy, open the Worker's root URL and press
**Check my setup**.

## Onboarding flow

The onboarding wizard in the app drives this end to end. Under the hood the
Worker exposes three endpoints:

1. **Validate.** `POST /validate` returns `{ok, detail}` for every credential.
   The landing page's **Check my setup** button calls this and renders a green ✓
   / red ✗ per credential (never the secret values).
2. **Check the round-trip.** `GET /whoami` proves your Direction-A credentials
   work by resolving your account against our app.
3. **Complete.** `POST /complete` re-validates and, if everything is green,
   calls our app to flip your status to onboarded and unlock the product.

## Advanced / CLI alternative (`wrangler`)

Prefer the command line? You can deploy and set secrets with `wrangler` instead
of the dashboard. You need `wrangler` and a login to **your** Cloudflare account
(`wrangler login`).

```
# 1. Pull this repo and install
npm install

# 2. Set your secrets (one prompt each). At minimum the Direction-A pair plus
#    whichever services you're connecting:
wrangler secret put DY_CLIENT_ID
wrangler secret put DY_CLIENT_SECRET
wrangler secret put DY_SETUP_SECRET           # at least 32 characters, e.g. openssl rand -hex 32; typed on the setup page
wrangler secret put ALLOWED_ADMIN_IPS         # your office/home IPs or CIDRs, comma separated; setup cannot complete without it
wrangler secret put GCP_SERVICE_ACCOUNT_KEY   # paste the whole service-account JSON
wrangler secret put S3_ACCESS_KEY_ID
wrangler secret put S3_SECRET_ACCESS_KEY
wrangler secret put S3_REGION                 # e.g. us-east-1 (or "auto" for R2)
wrangler secret put S3_BUCKET
wrangler secret put S3_BACKUP_BUCKET          # optional — Tier-1's own UNLOCKED bucket; unset = same as S3_BUCKET
wrangler secret put S3_ENDPOINT               # optional — only for R2/MinIO/Wasabi
wrangler secret put STRIPE_SECRET_KEY
wrangler secret put R2_PROVISION_API_TOKEN  # ACCOUNT-owned token (Manage Account -> Account API Tokens): Workers R2 Storage: Edit + Account API Tokens: Edit
wrangler secret put ANTHROPIC_API_KEY
wrangler secret put OPENROUTER_API_KEY
wrangler secret put OPENAI_API_KEY          # also covers Codex (same key/account)

# 3. Confirm APP_BASE_URL in wrangler.toml points at our app, then deploy
npm run deploy
```

## Endpoints

| Method + path | Purpose |
| --- | --- |
| `GET /` | thin landing page (HTML): intro, onboarding-wizard link, and a live **Check my setup** self-check button |
| `GET /health` | liveness and capabilities — `{ok:true, service:"agency-orchestrator", baselineKeys:[…], blockEntryKeys:[…]}`; the app reads the key lists before it signs a new `waf-edge-sync` key |
| `POST /validate` | needs proof (see `DY_SETUP_SECRET`). Runs every validator; returns `{ok, gcp, s3, stripe, ai, r2Provision, cfDns, adminIps, callerGuard}`, each `{ok, detail}` |
| `GET /whoami` | needs proof. Exercise Direction-A end-to-end; returns `{ok, accountId}` |
| `POST /complete` | needs proof. If all green, call our app's onboarding-complete route; returns `{ok, validation, callback}`. Refuses with 409 while `ALLOWED_ADMIN_IPS` is empty |
| `POST /actuate` | runs one signed Direction-B job (ed25519 signature and a single-use nonce). Only the platform calls it |
| `POST /media/sign-put`, `/media/replace`, `/media/delete`, `/media/rename`, `/media/list` | hub#222: the site-facing media API. A site's mu-plugin calls it with its own credential; the backup runner calls `/media/sign-put` and `/media/replace` with a restore token (see [Media soft delete](#media-soft-delete) and [Restore write credential](#restore-write-credential-media-restore-write-credential)) |
| `POST /media/backup-actuate` | agency-orchestrator#122: the cell's backup runner redeems a signed `media-backup-read-credential`, `media-backup-drive-token` (legacy), `media-backup-drive-read-token`, `media-backup-upload-session`, `media-backup-delete`, `media-backup-full-archive-read` or `media-restore-write-credential` job (see [Backup runner route](#backup-runner-route)) |
| `POST /mcp` | agency-orchestrator#203: the relay of site-scoped session MCP calls (see [Session MCP relay](#session-mcp-relay)) |

> `POST /complete` re-validates and calls our app's `onboarding-complete` route
> (now live). It stays resilient — if that callback is ever unreachable it still
> validates and reports `callback.ok:false` rather than failing outright.

## Session MCP relay

`POST /mcp` lets the CLI in a terminal or SSH session of one of your sites call the
doubleyoup MCP, limited to that site. The request carries `Authorization: Bearer dys_...`
(the session token that app mints when the session opens) and one JSON-RPC request or a
batch as the body. The Worker forwards the token and the raw body to app's
`POST /api/agency/agent-cli-mcp` with the Worker's own app login, and returns app's
status and body with `cache-control: no-store`. App's `/api/mcp` and its Cloudflare rule
are not involved.

- The Worker checks only the shape of the token and the body size. A missing or
  malformed token gets `401` and a body over about 1 MiB gets `413`; app is not called
  in either case. App decides whether the token is valid.
- The route has no IP lock: terminal sessions leave from shared addresses. The rate
  limit counts each caller IP and token hash on its own, so one busy session does not
  block the others behind the same gateway address. A second, coarser counter per IP
  alone stops a caller that sends a new random token with each request.
- The Worker never logs the token or the body. A refusal logs its reason, and a
  non-2xx answer from app logs the status only.

## IP lock (hub#837)

Every route answers only the callers on its allow list. The caller IP is
Cloudflare's `CF-Connecting-IP` header.

| List | Where it lives | Who changes it |
| --- | --- | --- |
| platform | `PLATFORM_IPS` in the `[vars]` of `wrangler.toml` | doubleyoup, in this repo (your fork gets it when it syncs) |
| admin | the `ALLOWED_ADMIN_IPS` Worker secret | you (the setup page shows the command, with your current IP filled in) |
| cell | one value in the `IP_LOCK` KV namespace (wrangler creates it on deploy) | the platform, with the signed op `ip-lock-cell-ips-set` |

| Route | Lists |
| --- | --- |
| `/actuate`, `/health` | platform |
| `/validate`, `/whoami`, `/complete` | platform, admin |
| `/` (setup page), `/enroll-host` | admin |
| `/media/*` | cell, platform |

Each entry is an IPv4 or IPv6 address or a CIDR range of either family,
separated by commas. A bad entry is dropped with a log line; it never widens a
list. Until `ALLOWED_ADMIN_IPS` is set, the routes that take the admin list
stay open (each still needs its own proof), so you can finish setup;
`/complete` refuses until it holds a valid entry. A secret that is set but holds
only bad entries does not open these routes: every caller outside the platform
list misses. Fix the secret in your Cloudflare dashboard to get back in.

`IP_LOCK_MODE` is an optional Worker **secret**, not a var, so a redeploy and a
fork sync keep it. It decides what a miss does:

- `log` (the default, also when unset or unknown): the request goes on, and the
  Worker writes one line: `ip-lock: miss route=<method> <path> lists=<lists> mode=log misses=<count>`.
  The line never holds the caller IP (nor does a dropped-entry line): it holds the route, the lists, the mode and a count.
- `enforce`: the same line, and the caller gets a bare `404`.

A caller on the list writes no log line.

Turn `enforce` on with `wrangler secret put IP_LOCK_MODE` (value `enforce`). Go
back to `log` with `wrangler secret delete IP_LOCK_MODE`. With no secret the
Worker runs in `log` mode and the `ip-lock-state` op answers `mode: log`.
Switch order for a Worker that still has the old `IP_LOCK_MODE = "log"` var:
deploy this build first (it has no such var), then put the secret. A deploy of
any build that still defines the var replaces (deletes) the secret, so the
Worker silently goes back to `log`. After such a deploy (an unsynced fork or a
rollback to an older version), put the secret again.

The platform uses three signed ops for the lock:

- `ip-lock-cell-ips-set` `{ips, version}`: replace the cell list. At most 256
  public entries (no private, loopback or link-local range; IPv4 /16 or
  narrower, IPv6 /32 or narrower). A version older than the stored one is refused.
- `ip-lock-state` `{}`: the mode, the size of each list, and the cell list
  version and update time. It never returns an admin IP.
- `gcp-router-nat-ips-get` `{project, region, routerName}`: the egress IPs of the
  cell's Cloud NAT (`routers.getRouterStatus`), read with your service account.

### Cell egress list and stale cell IPs (agency-orchestrator#220)

A cell calls your sites from its own egress IPs (loopback calls, the cell agent,
cron). Two signed ops keep the platform's WAF rules from challenging those calls,
and one op finds your own rules that still name an old cell IP:

- `ip-lock-egress-list-set` `{ips, version}`: make the account IP list
  `doubleyoup_cell_egress` hold exactly `ips` (same checks as `ip-lock-cell-ips-set`;
  `[]` empties it). The Worker creates the list with the description
  `doubleyoup cell egress list; kept by ip-lock-egress-list-set` and writes only a
  list that carries it: a list of the same name that you made by hand is never
  changed, and the op is refused. It removes the extra entries and adds the missing
  ones; a second run with the same IPs writes nothing. A version older than the
  stored one is refused. The token needs **Account → Account Filter Lists → Edit**.
- `waf-edge-sync` with `cellEgressList: true`: these rules get
  ` and not ip.src in $doubleyoup_cell_egress`: `doubleyoup-wpadmin-geo`,
  `doubleyoup-login-gate`, `doubleyoup-frontend-geo`, `doubleyoup-edge-asn-challenge`,
  and in the ban chunks every whole-host (`all`) clause and every per-site country
  deny. IP, User-Agent and query bans, the ban list rules, the country block,
  the xmlrpc and probe-path rules and the rate limits are not exempted. Without the
  key, every rule text is the same as before. Send the key only after the list exists.
  `waf-rule-upsert` takes the same optional `cellEgressList: true` and applies it to
  its three rules (`doubleyoup-wpadmin-geo`, `doubleyoup-login-gate`,
  `doubleyoup-frontend-geo`). Send it on every `waf-rule-upsert` for a zone that
  `waf-edge-sync` wrote with the key: a run without it writes those three rules back
  without the exemption.
- `waf-cell-ip-audit` `{zone, currentIps, retiredIps}`: read-only. It reads the
  zone's custom rules and, for each rule that the platform did not write, reports
  an `ip.src` set or comparison that holds a retired IP (or a CIDR that covers one)
  and does not cover every current IP, and each `$list` reference, by list name
  (the Worker does not read your lists). It changes nothing. The token needs
  **Zone → Zone WAF → Read**.

### Per-IP rate limit (hub#840)

After the IP lock and before any handler, the Worker counts each request against
the caller's `CF-Connecting-IP`. The count uses the Workers Rate Limiting binding
(`[[ratelimits]]` in `wrangler.toml`, one binding per class), so it costs one
rate-limit check per request and no Durable Object call. The count is per
Cloudflare location, so the limit is approximate.

| Route | Limit per IP |
| --- | --- |
| `POST /validate`, `GET /whoami`, `POST /complete`, `POST /enroll-host` | 10 per 60 s |
| `POST /actuate` | 600 per 60 s |
| `POST /media/*` (also `/media/backup-actuate`) and `POST /agent-cli/*` | 1200 per 60 s (one shared counter) |
| `POST /mcp` | two counters (agency-orchestrator#203): 6000 per 60 s for each caller IP, and 600 per 60 s for each caller IP and session token hash |

`GET /` and `GET /health` are not limited. Over the limit, the caller gets a
`429` with `Retry-After: 60`, and nothing else runs: the Worker reads no body,
verifies no signature, calls no nonce store and makes no outbound call. A request
with no usable `CF-Connecting-IP` counts against one shared "missing" key, so it
does not skip the limit. In `enforce` mode an IP-lock miss is still a bare `404`
and never counts here. The write of a `429` is one log line,
`rate-limit: refused route=<method> <path> class=<class> limit=<n>/60s refusals=<count>`,
with no caller IP. The onboarding limit after the proof check (30 a minute per
Worker) stays as it is.

A Worker whose `wrangler.toml` has not taken the `[[ratelimits]]` blocks yet
serves as before, with no per-IP limit, and writes one log line per isolate.

`POST /validate` shows a `callerGuard` row: the mode, the number of valid platform
entries and the cell list state (never synced, or its entry count and version).
It is informational: it never turns the roll-up red in `log` mode. In `enforce`
mode an empty platform list turns it red.

**Known limit.** A refused or rate-limited request still reaches the Worker, so it
still counts as a Worker request on your Cloudflare bill. The IP lock and this
limit protect the work behind the request, not the request count. A zone or WAF
rule in front of the Worker would stop them earlier; it is out of scope here.

## wp-admin exceptions (agency-orchestrator#176)

The wp-admin geo block (`doubleyoup-wpadmin-geo`) has two agency-owned exceptions. Both survive every
`waf-rule-upsert` and every `waf-edge-sync` baseline rewrite.

**Extra countries.** The platform may send `wpAdminCountryAdditions` (top level for `waf-rule-upsert`,
inside `baseline` for `waf-edge-sync`): at most 20 known uppercase ISO 3166-1 alpha-2 codes, unique and
sorted. `RU`, `CN` and `KP` are refused, because the baseline blocks them outright. An omitted or empty
list means no additions. The Worker appends each code that the baseline does not already allow, in
sorted order, after the baseline countries. Only the wp-admin rule changes; the front-end geo rule, the
country block, the login challenge and the agent skip stay as they are. The platform never sends an
expression, an action, a list name or a replacement country list.

**Office IPs.** Create an IP list named exactly `doubleyoup_wpadmin_allow_ips` in the Cloudflare account
of your zone (Manage Account → Configurations → Lists), and add your office IPs and CIDRs there. You own
the items: the Worker never reads, counts, changes or creates them, and the platform never sees them.
Cloudflare accepts wide ranges in an IP list, so the platform cannot enforce a narrower range limit. An
item can only open the wp-admin and login surface; the login challenge and WordPress sign-in still apply.
Before each WAF write, the Worker reads the metadata of the account's lists (`GET
/accounts/{account_id}/rules/lists`, one extra Cloudflare call per op):

- list present (also when empty): the wp-admin rule gets ` and not (ip.src in $doubleyoup_wpadmin_allow_ips)`, and the result carries `"wpAdminIpList": { "name": "doubleyoup_wpadmin_allow_ips", "state": "referenced" }`;
- list proven absent: the clause is left out, the rule works as before, and the result says `"state": "missing"`;
- denied, failed, malformed or incomplete read, a list of another kind, or two lists with the name: the op refuses before any rule write.

Without additions and without the list, the wp-admin expression is byte-identical to the expression before
this change. The list is not a platform ban list: ban-list sync never binds, reconciles or deletes it.

**Token.** `CF_DNS_API_TOKEN` needs at least **Account → Account Filter Lists → Read** on the zone's
account ([Get lists](https://developers.cloudflare.com/api/resources/rules/subresources/lists/methods/list/)
accepts Read or Edit; [permission names](https://developers.cloudflare.com/fundamentals/api/reference/permissions/)).
Ban-list sync already needs **Edit**, which includes the read. `/validate` checks the read with a
metadata-only call; a successful read does not prove Edit. The list is referenced in a rule as
`$doubleyoup_wpadmin_allow_ips` ([rules language lists](https://developers.cloudflare.com/ruleset-engine/rules-language/values/#lists)).

**Orchestrator twin.** The twin builder takes the same inputs: the baseline input plus
`wpAdminCountryAdditions` (validated as above) and a `wpAdminIpListReferenced` boolean. Its output strings
must match this Worker: allowed countries are the baseline order followed by the sorted additions absent
from the baseline, and the list clause is the exact text above, appended last. The additive result field
is `wpAdminIpList: { name: "doubleyoup_wpadmin_allow_ips", state: "referenced" | "missing" }`.

**Rollout.** An agency gets this with GitHub **Sync fork** and a redeploy. Add the Filter Lists Read
permission to the token first: after the redeploy, both WAF ops refuse until the token can read the lists.

## Account IP lists (`waf-edge-sync` `lists`)

agency-orchestrator#132. A `waf-edge-sync` job may carry `lists: { block?, challenge? }`: the FULL contents
(IP or CIDR values, at most 10,000 items across both lists) of the two IP lists the app owns. The Worker
brings the lists `doubleyoup_ban_block` and `doubleyoup_ban_challenge` to exactly those contents (add what is
missing, remove what is extra) and adds one rule per list, `ip.src in $<list>`, after the own-infra skip rule.
A list key left out, or the whole `lists` field left out (an older job), leaves that list alone. An empty array
empties it. The platform never sends a list name; the names are constants in the Worker.

- **Token.** The job needs **Account → Account Filter Lists → Edit** on the zone's account. Without it the op
  returns `token-scope-missing` and writes nothing.
- **Ownership.** The Worker writes only a list that has its own name AND its description marker
  `doubleyoup app ban list; zone=<zone tag>`. A hand list with one of these names is refused with `invalid`.
- **One zone per pair.** The pair binds to the zone of its first sync. A sync for another zone of the same account
  is refused with `list-zone-conflict` before any write.
- **Caps.** The Worker refuses, before any write, when the account would have more than 10 lists or more than
  10,000 items across all lists (the hand lists count too), or when the rules would pass the plan's custom-rule cap.
- **Own-infra skip rule.** `ownInfraSkipRuleId` is the id of the agency's own `skip` rule in the zone's custom
  ruleset. When it names one, the list rules go directly after it. The Worker finds the rule by id only, never by
  name, and never moves, edits or creates it. The sync result reports `ownInfraSkipRule`: `found` (placed after the
  rule), `unset` (no id sent), `not-found` or `not-skip` (the default position is used).
- **Bot guard.** Every ban rule (the list rules and the block and challenge chunks) carries `and not cf.client.bot`.
  The first sync after this change rewrites each zone's ban rules once; later syncs write nothing. The result
  carries `botGuard: true`.

## Agent lock (`waf-edge-sync` `baseline.agentLockHosts`)

doubleyoup#926. The cell-agent hosts run commands on your cell behind a bearer token. The agent lock closes
them at the Cloudflare edge to everyone but two callers: the platform's egress IPs and this Worker. It is one
custom rule, `doubleyoup-agent-lock` (action `block`), that `waf-edge-sync` owns:

```
lower(http.host) in {<agentLockHosts>} and not ip.src in {<platformCheckIps>} and not cf.worker.upstream_zone eq "<workerZone>"
```

- **Off by default.** The lock is on only when the job carries `baseline.agentLockHosts`: 1-30 lowercase hosts,
  strictly ascending, each also in `baseline.agentHosts`. A job with the key must also carry `platformCheckIps`,
  or it is refused (the platform would lock itself out). With the key absent, an existing lock is switched off
  in place (never deleted), and none is created.
- **No other exemption.** The agency IP list and the cell egress list do not pass the lock, and "any Worker"
  never does: anyone can deploy a Worker.
- **Worker zone.** The Worker reads its own origin (the host the platform reached it on). On
  `<name>.<subdomain>.workers.dev` the zone is `<subdomain>.workers.dev`. On the job's zone, or a host inside
  it, the zone is the job's zone. On any other host the Worker writes no lock (an existing one is left as it
  is), reports `agentLock: { ok: false, code: "worker-identity-unknown" }`, and applies the rest of the sync.
  A good run reports `agentLock: { ok: true, workerZone }`.
- **Place and plan.** The rule goes after the block chunks and before `doubleyoup-country-block`. It counts as
  a rule in the cap maths, and its creation counts as an addition, so a Free zone refuses it with `planTooSmall`.
- **When the lock refuses this Worker.** An agent call (wp-cli, db export and import, SSH keys, branded media,
  R2 site keys, agent CLI, software inventory) that gets an HTTP 403 that is not the agent's own JSON reports
  "the Cloudflare edge lock refused the call" and writes one log line, so it is not mistaken for a bad token.

## Backup runner route

agency-orchestrator#122: each cell has a backup VM in your GCP project
(`dy-backup-<cell>-1`). The platform starts it with `gcp-instance-restart`
(a stopped VM is only started) and the VM powers itself off after its run. The
runner on it asks the app for a signed job and sends it to
`POST /media/backup-actuate`, body `{job, signature}` as for `/actuate`.

- **Who can call it:** a caller on the cell list or the platform list (the
  `/media/*` row of the IP lock). The runner calls from the cell's own egress
  IP, so that IP must be in the cell list (`ip-lock-cell-ips-set`).
- **What it runs:** only `media-backup-read-credential`,
  `media-backup-drive-token` (legacy, see
  [Backup Drive capabilities](#backup-drive-capabilities-agency-orchestrator274)),
  `media-backup-drive-read-token`, `media-backup-upload-session`,
  `media-backup-delete`, `media-backup-full-archive-read` and
  `media-restore-write-credential`. The job must carry a valid app signature, a fresh
  timestamp and an unused nonce, exactly as on `/actuate`. An unsigned or
  wrongly signed job gets `401`; any other op gets `403`, and nothing runs.
- **Why `/actuate` stays platform-only:** `/actuate` runs every op, including
  the ones that create VMs, change DNS and change the IP lock. Opening it to
  cell IPs would let a compromised cell VM send any captured signed job from
  its own IP. The narrow route limits a cell caller to these media ops.

## HTML edge-cache counts (`zone-cache-stats`)

Read-only Direction-B operation for doubleyoup#789. The platform sends the normal
signed `POST /actuate` envelope; `job.params` is an opaque JSON **string**, covered
by the existing ed25519 signature and single-use nonce:

```json
{
  "job": {
    "op": "zone-cache-stats",
    "params": "{\"windowEnd\":\"2026-12-04T10:00:00.000Z\"}",
    "accountId": "<agency account id>",
    "timestamp": "<fresh dispatch timestamp>",
    "nonce": "<fresh single-use nonce>"
  },
  "signature": "<base64 ed25519 signature>"
}
```

`windowEnd` is the sole operation parameter: canonical UTC ISO
`YYYY-MM-DDTHH:00:00.000Z`, not in the future and at most 31 days old at receipt.
The Worker derives `windowStart` exactly 24 hours earlier. It rejects all other
keys, including zones, hosts, filters, GraphQL, tokens and pagination cursors.
Invalid params use the existing HTTP 400 dispatch response; unverified or replayed
jobs use the existing HTTP 401 response. A verified collection returns HTTP 200:

```json
{
  "ok": true,
  "op": "zone-cache-stats",
  "windowStart": "2026-12-03T10:00:00.000Z",
  "windowEnd": "2026-12-04T10:00:00.000Z",
  "hosts": [{
    "host": "www.customer.example", "pages200": 1250, "cached200": 1000,
    "cacheStatusCounts": { "hit": 900, "stale": 60, "updating": 40, "miss": 120, "expired": 80, "revalidated": 0, "dynamic": 40, "bypass": 10, "other": 0 },
    "originRequests": 3100, "originSecondsByHour": [12.5, 8.25, 0, "… 24 values in all"]
  }]
}
```

The scope is only `CF_CUSTOM_HOSTNAME_ZONE` when set; otherwise the Worker pages
all zones visible to its own `CF_DNS_API_TOKEN`. It processes every selected zone,
including Cloudflare-for-SaaS customer hosts returned by that zone's analytics.
It queries `httpRequestsAdaptiveGroups` on `[windowStart, windowEnd)` with
`requestSource: eyeball`, `edgeResponseContentTypeName: html` and
`edgeResponseStatus: 200`, `clientRequestPath_notlike: /wp-admin/%` (editor requests
are left out) and `userAgent_notlike: %Uptime-Kuma%` (the uptime monitor is left out),
grouped by `clientRequestHTTPHost` and `cacheStatus`. `pages200` sums
request counts; `cached200` uses the same filters plus exactly `hit`, `stale` and
`updating`. These are Cloudflare adaptive counts, potentially sampled estimates,
not row counts or percentages. Empty cached results mean zero cached requests;
a successful empty `hosts` means no matching requests. No synthetic zero rows
are added for hosts absent from analytics.

Each host row also has an optional `cacheStatusCounts` (hub#53): the same population as
`pages200`, split by Cloudflare `cacheStatus`. Its keys are `hit`, `stale`, `updating`,
`miss`, `expired`, `revalidated`, `dynamic`, `bypass` and `other`, each a finite,
non-negative number. A status that Cloudflare returns but that is not in this list is
counted under `other`. The keys sum to `pages200`, and `hit + stale + updating` equals
`cached200`, each within the rounding of the adaptive counts (half a request for each
summed key). The breakdown is not an extra query: `cacheStatus` is a second dimension of
the `all` alias, which now pages by (host, cacheStatus) the way `origin` pages by
(host, hour), so a host that spans pages is summed once. A host with only origin rows has
an all-zero breakdown. A sum that does not match fails the whole measurement
(`collection-failed`), never a partial breakdown. A consumer must accept a host row
without the field. No path, IP or user agent is read for it.

A third alias, `origin`, reports the web node time that each host's requests used.
It queries the same window with only `originResponseDurationMs_gt: 0` (no source,
content type, status, path, user agent or cache filter: editors, `admin-ajax`,
`wp-json`, monitors and bots are all load), grouped by `clientRequestHTTPHost` and
`datetimeHour`, with `count` and `avg { originResponseDurationMs }`. For each host,
`originRequests` sums the counts, and `originSecondsByHour` holds exactly 24 values:
hour 0 is the first hour of the window, and the value is the sum of
`count × avg / 1000` for that hour (0 for an hour with no row). The origin time is
wait time, not CPU, and it is an estimate from Cloudflare's adaptive sampling. The
`hosts` list is the union of the hosts of `all` and `origin`: a host with only origin
rows has `pages200: 0` and `cached200: 0`, and a host with no origin rows has
`originRequests: 0` and 24 zeros. The host limit applies to that union. An origin hour
outside the window, or a negative or non-finite value, fails the whole measurement.

The total alias pages in ascending (host, cacheStatus) order (a page that ends in the middle of a host makes the next page start at that host again, `clientRequestHTTPHost_geq`, and skip the rows it has counted). The cached alias pages in ascending host order. Both use internal cursors and page independently. The origin alias pages in ascending (host, hour) order: a page that
ends in the middle of a host makes the next page start at that host again
(`clientRequestHTTPHost_geq`) and skip the rows at or before the last (host, hour)
it has counted; a page that makes no progress fails the measurement. All three
aliases share one request budget. Port-bearing hosts and IP literals are excluded,
host names are lowercased, and duplicate hosts across selected zones are summed. No URLs, client
IPs, cookies, credentials or raw analytics leave the Worker.

A failed zone, missing scope, GraphQL error, malformed/inconsistent count or
non-progressing page fails the entire measurement with **no partial hosts**:

```json
{ "ok": false, "op": "zone-cache-stats", "reason": "analytics-read-missing", "detail": "CF_DNS_API_TOKEN needs Zone → Analytics → Read on every selected zone." }
```

`analytics-read-missing` identifies an Analytics authorization denial;
`collection-failed` covers other failures, including unavailable zones and API or
runtime limits. Details and logs contain bounded locally authored messages,
never provider bodies or tokens. Collection makes no retries or mutations. It
fails closed after 40 Cloudflare requests or a 60-second run budget, with a
10-second timeout per request, an 8 MiB response cap and a 50,000-host aggregation
limit. Consumers must preserve
their previous successful measurement on failure, not record a zero.

Add **Zone → Analytics → Read** to `CF_DNS_API_TOKEN` on every selected zone.
`POST /validate` reports `cfDns.analytics: {canReadAnalytics, reason?, detail}`
using the same zone scope and analytics filters (one row per alias per zone).
This is **advisory**: a missing Analytics permission never changes `cfDns.ok`,
blocks `/complete`, or prevents onboarding. Collection allocates temporary host
maps and makes paged API reads per run; it adds no persistent per-site resources.

## Scoped analytics reads (`cf-graphql-read`)

Read-only Direction-B operation for doubleyoup#903 (agency-orchestrator#131). The
platform sends one Cloudflare GraphQL Analytics query in a signed job, and the
Worker runs it with the agency's own `CF_DNS_API_TOKEN`. The Worker parses the
query into its syntax tree (the `graphql` package) and refuses it, before any
Cloudflare request, unless every part of it stays inside the scope that the
signed job names. Example `job.params` (a JSON string in the envelope):

```json
{
  "query": "{ viewer { zones(filter: {zoneTag: \"<zone tag>\"}) { firewallEventsAdaptive(limit: 50, filter: {datetime_geq: \"2026-12-03T10:00:00Z\", datetime_lt: \"2026-12-04T10:00:00Z\", clientRequestHTTPHost: \"www.site.example\"}) { action clientIP datetime } } } }",
  "profile": "open",
  "zoneTags": ["<zone tag>"],
  "hosts": ["www.site.example"],
  "maxWindowSeconds": 86400,
  "maxRowsPerDataset": 100,
  "maxRequests": 1,
  "maxResponseBytes": 1000000,
  "timeoutMs": 10000
}
```

| Param | Rule |
| --- | --- |
| `query` | One GraphQL document, at most 20,000 characters and 4,000 tokens |
| `profile` | `fixed` (a query the app's own code builds) or `open` (a query a user wrote); a job without it is `open` |
| `zoneTags` | 1-50 zone tags; every `viewer.zones` filter must test only `zoneTag` / `zoneTag_in` against them |
| `accountTags` | optional, 1-10 account tags; without it the query may not read `viewer.accounts` |
| `hosts` | optional, 1-1,000 lowercase hosts; set for a site-scoped job |
| `maxWindowSeconds` | widest `datetime` window of one dataset filter, at most 86,400 |
| `maxRowsPerDataset` | highest `limit` of one dataset, at most 10,000 (`fixed`) / 1,000 (`open`) |
| `maxRequests` | Cloudflare requests of the job (retries after 429 / 5xx included), at most 3 (`fixed`) / 1 (`open`) |
| `maxResponseBytes` | response size cap, at most 8 MiB (`fixed`) / 1 MiB (`open`) |
| `timeoutMs` | time budget of the whole job, at most 30,000 |

The Worker refuses: more than one operation; a mutation or subscription;
introspection (`__schema`, `__type`, `__typename`); any fragment; variables
and directives; a root field other than `viewer`; a `viewer` field other than
`zones` or an allowed `accounts`; a dataset other than `firewallEventsAdaptive`,
`firewallEventsAdaptiveGroups`, `httpRequestsAdaptive` and
`httpRequestsAdaptiveGroups`; a dataset without a literal `limit`; a dataset
filter without both a lower (`datetime_geq` / `_gt`) and an upper
(`datetime_lt` / `_leq`) bound, or with a wider window than the job allows; and
a filter key given twice. Only terms that hold for every row count as a bound:
the top level of the filter and of each `AND` element, never an `OR` element.
For a site-scoped job each dataset filter must test `clientRequestHTTPHost` or
`clientRequestHTTPHost_in` against the job's hosts at that level. In every job
the host field takes only equality and `_in`, anywhere in the filter.

**Columns.** Each dataset has its own column list in
`src/dispatch-params-cf-graphql-read.ts` (deny by default). The list applies to
the selection (for a groups dataset: `count`, the fields in `dimensions` and in
`sum` / `avg`), to every filter key after its operator suffix (`_in`, `_like`,
`_geq`, ...) is cut off, at any depth of `AND` / `OR`, and to every `orderBy`
value. A column may not have an alias. Query-string, referer, cookie and header
columns and `matches` / `metadata` are on no list, in either profile.

**Profiles.** The app sets `profile` from its code path, never from a tool
argument.

| Filter | `fixed` | `open` |
| --- | --- | --- |
| `clientRequestPath` | `=`, `_in`, `_like`, `_notlike` | `=`, `_in`; `_like` / `_notlike` only for `/segment`, `/segment/%` or `%.ext`, else `path-pattern-too-specific` |
| `userAgent` | `=`, `_like` | `=`, `_like` |

A free path pattern plus counts would read a full path one character at a time
(`/reset/a%`, `/reset/b%`, ...), so an `open` job gets only the coarse forms and
the lower ceilings above.

The Worker sends the printed syntax tree, not the job's text, so Cloudflare runs
exactly the query that was checked. A success returns Cloudflare's `data`
unchanged except the path cut: in both profiles the Worker cuts every returned
`clientRequestPath` to its first segment (`/reset/abc123` becomes `/reset`). It
does not merge rows, so two rows can show the same cut path:

```json
{ "ok": true, "op": "cf-graphql-read", "data": { "viewer": { "zones": [{ "firewallEventsAdaptive": [] }] } } }
```

A refused query is an HTTP 400 dispatch response with the reason. A failed read
returns `ok: false` with `reason` `analytics-read-missing` (the token lacks the
Analytics permission), `graphql-error` (Cloudflare refused the query; `errors`
carries up to 5 Cloudflare messages), `limit-exceeded` (timeout, response size
or a dataset with more rows than allowed), `zone-not-readable` (Cloudflare
returned fewer zones or accounts than the query named, because the token cannot
read one of them; the Worker writes a log line) or `read-failed`. No partial
data is returned. The token needs **Zone → Analytics → Read** on every zone of
the job, and **Account → Analytics → Read** for an accounts read. The op adds no
persistent per-site resources.

**Rollout.** Each agency's `CF_DNS_API_TOKEN` needs **Zone → Analytics → Read**
for this op, and the app's `get_edge_protection_state` tool also needs WAF read
(**Zone → Zone WAF → Read**). The platform cannot add a permission to an
agency's token. Turning the feature on for an agency is Jason's step, after the
agency's token has these permissions.

## Branded media ops

hub#133: the platform serves a site's media from a branded host, either
`<slug>-media.<your-zone>` or `media.<customer-domain>` (a Cloudflare-for-SaaS
custom hostname on your zone). It creates the three pieces in **your**
Cloudflare account through these signed `/actuate` ops, all with
`CF_DNS_API_TOKEN`. Every op checks the hostname grammar (lowercase FQDN, no
wildcard) and refuses an unknown param key.

| Op | Params | What it does |
| --- | --- | --- |
| `custom-hostname-upsert` | `{hostname, customOriginServer, repointFromOriginServer?}` | hub#46. Creates the custom hostname on `CF_CUSTOM_HOSTNAME_ZONE`; `customOriginServer` must be inside that zone. Idempotent. `action` is `created`, `recreated`, `unchanged` or `repointed`. With `repointFromOriginServer` (inside the zone too, and not equal to `customOriginServer`), a live entry that forwards to exactly that origin gets a PATCH of `custom_origin_server` only, so its SSL settings and certificate stay (`repointed`, a cross-cell move, planning/68 §6.4). An entry with any other origin is never edited |
| `custom-hostname-get` | `{hostname, customOriginServer}` | hub#46, read only. Returns `status`, `sslStatus`, `customOriginServer` and `errors` (the status op) |
| `custom-hostname-delete` | `{hostname, customOriginServer}` | hub#46. A hostname that is already gone is `already-absent` (ok). All three hub#46 ops carry the same `{hostname, customOriginServer}` shape; `customOriginServer` must be inside `CF_CUSTOM_HOSTNAME_ZONE` |
| `worker-route-upsert` | `{zone, hostname, routeId?}` | Creates the route `<hostname>/*` → `MEDIA_WORKER_SCRIPT` in `zone` and returns its `routeId` (`created`). The zone is resolved with your token; the hostname must be in the zone or be a custom hostname of it. An existing route for the pattern is `unchanged` (with its `routeId`) when it points at the media Worker; a route to another script is refused (`foreign`), never repointed. A failed create (for example a race with another upsert) is `ok:false`; a re-run converges. Store the returned `routeId` and pass it back; without it the op lists the routes of your zone once |
| `worker-route-delete` | `{zone, hostname, routeId?}` | Deletes the route `<hostname>/*` only when it points at `MEDIA_WORKER_SCRIPT` (`deleted`). The route is read by its `routeId`; without one, or when it is stale (404), the op lists the routes of your zone once, so a replacement route is still found and deleted. No route for the pattern → `already-absent` (ok). A route to another script is refused (`foreign`). A `routeId` whose route has another pattern is refused. The delete never creates a route |
| `media-hostmap-upsert` | `{hostname, value}` | Writes `hostname → value` into the `HOSTMAP` namespace only. `value` must match `^[a-z0-9-]{1,46}$` (the media Worker's slug pattern) |
| `media-hostmap-delete` | `{hostname}` | Deletes the `HOSTMAP` entry. A 404 is `already-absent` (ok) |

There is no generic KV-write op and no op that routes to any other script.

## Media soft delete

hub#222: this Worker is the only writer of a site's R2 media bucket
(`doubleyoup-media-<prefix>`). The site holds no R2 key. Its mu-plugin calls
`POST /media/*` with a per-site credential, and every delete, rename and
overwrite first copies the old object to `trash/<UTC yyyy-mm-dd>/<key>`. A
bucket lock keeps `trash/` for 30 days; a lifecycle rule deletes it after 31.

Setup: add the secret `MEDIA_SITE_SECRET` (at least 32 characters, for example
`openssl rand -hex 32`). The routes and ops sign R2 requests with
`R2_PROVISION_API_TOKEN` (Cloudflare's S3 form of the token: its id and the
SHA-256 of its value), so that token must be set too. Changing
`MEDIA_SITE_SECRET` invalidates every site's credential until
`media-site-credential-install` runs again for each site.

**Site-facing routes.** `Authorization: Bearer <credential>`, where the
credential is `hex(HMAC-SHA256(MEDIA_SITE_SECRET, <bucket>))` (64 lowercase hex
characters, compared in constant time). Every body names the site's `bucket`.
A key must be under `<prefix>/`, never under `trash/` or `<prefix>/trash/`, and
never hold a `.` or `..` segment. Rate limit: 600 requests a minute per bucket
(answer 429 with `Retry-After`), counted after the credential check.

| Route | Body | What it does |
| --- | --- | --- |
| `/media/sign-put` | `{bucket, key, contentType, contentLength}` | Returns `upload: {method, url, headers, expiresAt}`: a presigned PUT, valid 10 minutes, that signs `if-none-match: *`, the content type and the length. Send exactly those headers. R2 answers 412 when the key exists, so a site can create but never overwrite |
| `/media/replace` | `{bucket, key, contentType, contentLength}` | Moves the current object to trash, deletes it, then returns a create-once `upload` for the key. No current object: `previous: "already-absent"` |
| `/media/delete` | `{bucket, key}` | Moves the object to trash, then deletes it. Missing: `status: "already-absent"` (ok) |
| `/media/rename` | `{bucket, from, to}` | Copies `from` to `to` (409 when `to` holds another revision, also one uploaded during the rename), moves `from` to trash, deletes `from`. Missing `from`: `already-absent` (ok) |
| `/media/list` | `{bucket, prefix, cursor?, startAfter?, maxKeys?}` | hub#588, read-only: one page of the site's live keys, `{ok, action: "list", entries: [{key, size}], nextCursor}`. `prefix` is `<prefix>/` or a folder under it, ending in `/`, never `<prefix>/trash/`. `cursor` is the `nextCursor` of the previous page (null = last page). `startAfter` is a key under `<prefix>/`. `maxKeys` is 1 to 1000 (default 1000). Keys under `trash/` or `<prefix>/trash/` are never returned. No lease, no write |

Each route is safe to retry. A trash copy keeps the metadata
(`x-amz-metadata-directive: COPY`) and is taken only while the source still has
the ETag the Worker read (`x-amz-copy-source-if-match`); an object that changes
in between is not deleted (409). Every Worker copy is create-once in R2
(`cf-copy-destination-if-none-match: *`), so a copy never replaces an object.
A revision is the ETag and the metadata: when the same key goes to trash twice
in one day as another revision (other bytes, or the same bytes with another
content type), the second copy goes to `trash/<day>.<revision hash>/<key>`,
because the lock forbids overwriting the first.

R2's DeleteObject takes no condition. So delete, replace and rename take a
60-second lease on the key being deleted (Durable Object instance
`media-lease:<bucket>`): a second request for the same key answers 409 and the
site retries. The final DELETE starts only while the lease has room for it, and
the same Durable Object turn records it as pending. A DELETE that times out or
gets a 5xx may still land at R2 later, so its record outlives the lease: while
the key still holds the revision that DELETE targeted, delete, replace and
rename of that key answer 409 (and nothing can re-create the key, because every
write is create-once). Once the key is absent or holds another revision, the
old DELETE has landed and the key is free. A record older than one hour is
dropped, and the Worker logs a warning with the bucket and the key. Any media
request on the bucket may drop an aged record of another key; each drop is
logged by the request that caused it. A DELETE
that R2 applies later than one hour is an accepted remaining risk: it is
smaller than the per-site R2 key with Object Read & Write that this replaces.
A trash copy counts only when R2 answers with a complete
`CopyObjectResult`; an unreadable, empty or cut-off answer fails the request
and nothing is deleted.

**Signed ops.**

| Op | Params | What it does |
| --- | --- | --- |
| `media-bucket-protect` | `{bucket}` | Lifecycle rule `doubleyoup-trash-expire` (delete `trash/` after 31 days) and bucket lock `doubleyoup-trash-lock` (`trash/`, 30 days). Keeps every other rule. A re-run writes nothing (`unchanged`). First reads the bucket's custom domains and `r2.dev` URL: a bucket with any custom domain or an enabled `r2.dev` URL is refused and nothing is written, because a direct binding serves `trash/` to anyone, past the media Worker (hub#950). Remove the binding, then run the step again |
| `media-site-credential-install` | `{slug, bucket, workerUrl, fileAgentUrl?, fileAgentToken?}` | Derives the site credential and posts it with `workerUrl` to the file-node cell-agent `/update-r2-config` (Worker mode), which writes `DOUBLEYOUP_MEDIA_WORKER_URL` and `DOUBLEYOUP_MEDIA_SITE_TOKEN` and removes `DOUBLEYOUP_R2_KEY` and `DOUBLEYOUP_R2_SECRET`. The answer never carries the credential. When the file node reports it (infra#35), the answer also carries `configSha256`, the sha256 of the `wp-config-real.php` it wrote (64 lowercase hex), for the caller to pass as `expectSha256` to `/revalidate-platform`. An older file node gives no field and the answer stays `ok: true`. A malformed value is a failure. Idempotent |
| `media-site-key-revoke` | `{slug, bucket, tokenId}` | Deletes the site's old R2 key, only when its name shows `r2-site-key-install` minted it for this bucket. Missing: `already-absent` |
| `media-trash-list` | `{bucket, prefix?, cursor?}` | One page (up to 1000) of `trash/<prefix>` objects: `entries` and `cursor` (null on the last page) |
| `media-restore` | `{bucket, trashKey, targetKey?}` | Copies a trash object back (default target: the key without `trash/<day>/`). A target with other bytes is refused (`code: 409`); with the same bytes it is `already-restored` |
| `media-bulk-credential` | `{bucket, prefix, ttlSeconds}` | An R2 temporary credential (object-read-write) for one bucket and one prefix under `<prefix>/`, 60 to 43200 seconds, for a bulk offload engine. An answer that carries a credential |
| `media-backup-read-credential` | `{bucket, prefixes, ttlSeconds}` | agency-orchestrator#67: an R2 temporary credential (**object-read-only**) for one media bucket and a subset of exactly `[<prefix>/, trash/]`, 60 to 3600 seconds, for the platform's media backup. Any other prefix, a permission field or a longer TTL is refused. An answer that carries a credential (see below) |
| `media-backup-drive-token` | `{}` | **LEGACY** (agency-orchestrator#90): a Google Drive access token (scope `.../auth/drive`, fixed) from the agency's own `GCP_SERVICE_ACCOUNT_KEY`. It stays only for the staged rollout of agency-orchestrator#274, and its removal is mandatory. An answer that carries a token (see below) |
| `media-backup-drive-read-token` | `{}` | agency-orchestrator#274: a Google Drive token with the fixed scope `.../auth/drive.readonly`, from `MEDIA_BACKUP_DRIVE_WRITER_KEY`. An answer that carries a token (see [Backup Drive capabilities](#backup-drive-capabilities-agency-orchestrator274)) |
| `media-backup-upload-session` | see below | agency-orchestrator#274: a resumable upload session URL for ONE new file, with the name and marks the Worker builds. An answer that carries a write capability for that file |
| `media-backup-delete` | see below | agency-orchestrator#274: a guarded permanent delete (generation, request or folder mode) with `MEDIA_BACKUP_DRIVE_DELETER_KEY`. A bounded per-target result |
| `media-backup-full-archive-read` | `{slug, ttlSeconds}` | agency-orchestrator#133: a presigned GET, 60 to 3600 seconds, of the newest Tier-2 full archive (`<slug>/<date>[T<time>Z]-full.tar.gz`) of one site in the Worker's own `S3_BUCKET`, for the backup runner's copy to the Shared Drive. An answer that carries a read URL (see below) |
| `media-restore-write-credential` | `{bucket, mode, ttlSeconds}` | agency-orchestrator#242 (hub#896): a restore token, 60 to 3600 seconds, for one media bucket and one mode (`add` or `replace`), for the backup runner's media restore. An answer that carries a token (see [Restore write credential](#restore-write-credential-media-restore-write-credential)) |

**Backup read credential (v1).** `media-backup-read-credential` is the read
side of the platform's media backups (infra#132). It never widens
`media-bulk-credential`, which stays read-write with one prefix.

- Params: `bucket` is a `doubleyoup-media-<prefix>` bucket. `prefixes` is a
  non-empty list without duplicates, taken only from `<prefix>/` (the live
  media) and `trash/` (the soft-deleted media). A sub-folder, another site's
  prefix, the bucket root or any other value is refused. `ttlSeconds` is an
  integer from 60 to 3600. No other field is accepted, so a caller can not ask
  for another permission.
- The Worker checks the allowlist again, then asks Cloudflare for one
  temporary credential: `permission: "object-read-only"`, the bucket, the
  prefixes and the TTL, under the parent key of `R2_PROVISION_API_TOKEN`.
- Success: `{ok: true, op, accountId, bucket, prefixes, permission:
  "object-read-only", endpoint, region: "auto", ttlSeconds, accessKeyId,
  secretAccessKey, sessionToken, expiresAt}`. `expiresAt` counts from the
  moment the request left, so it is never later than Cloudflare's own expiry.
  Send `sessionToken` as `x-amz-security-token` with every S3 request.
- Failure: `{ok: false, op, bucket, detail}` with the HTTP status and
  Cloudflare's message only. An answer without all three credential parts is a
  failure, and no part of it is returned.
- Refresh: there is none. The credential can not be extended; a backup that
  runs longer than the TTL asks for a new one with a new signed dispatch. The
  nonce of a dispatch works once, so a retry is a new dispatch too.
- The credential is in the answer only. The Worker does not log it or keep it,
  and the caller must not write it into an error, telemetry, a durable job or
  a replay record.

**Backup Drive token (v1, LEGACY).** `media-backup-drive-token`
(agency-orchestrator#90) is kept only for the staged rollout of
[agency-orchestrator#274](#backup-drive-capabilities-agency-orchestrator274),
and its removal is mandatory. It was the upload side of the media backups: the backup
runner uploads the ZIP files to the agency's own Google Workspace Shared
Drive. The Worker mints the token with the agency's own service-account key
(`GCP_SERVICE_ACCOUNT_KEY`, the same secret the `gcp-*` ops use). The platform
holds no Google key and no Drive.

- Params: `{}`. Any field is refused, so a caller can not choose a scope, a
  service account or a destination.
- The Worker mints an access token with the JWT-bearer grant (RS256, `iss` =
  the key's `client_email`, no `sub`). The scope is fixed in code:
  `https://www.googleapis.com/auth/drive`. The token reaches only the Drives
  the agency shared with the service account.
- Success: `{ok: true, op, accessToken, tokenType: "Bearer", expiresAt,
  serviceAccount, scope}`. `serviceAccount` is the key's `client_email`.
  `expiresAt` is one hour from the moment the request left, so it is never
  later than Google's own expiry.
- Failure: `{ok: false, op, detail}`. An unset or malformed
  `GCP_SERVICE_ACCOUNT_KEY` names the problem. A failed mint gives a fixed text,
  never Google's answer.
- Refresh: there is none. A backup that runs longer than the token asks for a
  new one with a new signed dispatch.
- The Worker does not configure the Drive ID or a folder. The app holds them.
- The token is in the answer only. The Worker does not log it or keep it, and
  the caller must not write it into an error, telemetry, a durable job or a
  replay record.

Agency setup for the Drive backups:

1. In the agency's GCP project (the project of `GCP_SERVICE_ACCOUNT_KEY`),
   enable the Google Drive API.
2. In Google Drive, create or pick the Shared Drive for the backups. Add the
   e-mail of the service account (`client_email` in the key) as a member with
   the **Content manager** role. It needs no domain-wide delegation.
3. Copy the Shared Drive ID from its URL (`drive.google.com/drive/folders/<id>`)
   and enter it in the app. The runner uploads with `supportsAllDrives=true`
   and that ID (or a folder in it) as the parent.

### Backup Drive capabilities (agency-orchestrator#274)

agency-orchestrator#274 (doubleyoup#1520) replaces `media-backup-drive-token`.
The backup runner gets **no Drive write token**. Two service accounts of the
agency stay inside this Worker:

| Secret | Role on the backup Shared Drive | Used by |
| --- | --- | --- |
| `MEDIA_BACKUP_DRIVE_WRITER_KEY` | **Contributor** (adds files and folders; cannot trash or delete) | `media-backup-upload-session` (layout folders and one new-file session), `media-backup-drive-read-token` (scope `drive.readonly`) |
| `MEDIA_BACKUP_DRIVE_DELETER_KEY` | **Manager** (a Content manager cannot permanently delete a Shared Drive item: Drive answers `404`) | `media-backup-delete` only |

The two must be different service accounts, and the deleter must not be the
account of `GCP_SERVICE_ACCOUNT_KEY` (the legacy op hands the runner a token of
that account). The Worker refuses the op otherwise. No key, writer token or
deleter token reaches an answer, a log line or telemetry.

**Agency setup:**

1. Use a Shared Drive for the backups only. Nothing else should be in it: the
   deleter is a Manager of the whole drive.
2. In the agency's GCP project, enable the Google Drive API and create two
   service accounts with no project roles, for example
   `dy-media-backup-writer` and `dy-media-backup-deleter`. Create one JSON key
   for each.
3. On the Shared Drive, add the writer as **Contributor** and the deleter as
   **Manager**. Neither needs domain-wide delegation.
4. Add both as Worker secrets (the whole JSON of each key), in the dashboard
   or with the CLI as in [Advanced / CLI alternative](#advanced--cli-alternative-wrangler).
   Delete the local key files.
5. Sync your fork (see [Keeping your Worker up to date](#keeping-your-worker-up-to-date)),
   so the Worker has the three ops. An agency that runs a fork gets nothing
   until this sync.
6. Run the generic permission check against that drive, with disposable files
   only: `npm run proof:media-backup-drive-capability -- --shared-drive <id>`
   with both keys in the environment ([PROOF-MEDIA.md](PROOF-MEDIA.md)). It
   writes only inside a new `dy-proof-274-<run>` folder and removes it.

This PR changes no live role. While the runner still uses the legacy op, the
old account keeps its Content manager role.

**Optional limits** (secrets, so a redeploy keeps them; an invalid value
refuses the op; no signed job can change them):

| Secret | Default | Meaning |
| --- | --- | --- |
| `MEDIA_BACKUP_RETENTION_FLOOR_DAYS` | `3` | The least days a generation stays after a newer full generation completed. A generation's own `dyRetentionDays` can only raise it |
| `MEDIA_BACKUP_DELETE_MAX_TARGETS` | `10` | Files or folders per `media-backup-delete` call (at most 100) |
| `MEDIA_BACKUP_MAX_SUBREQUESTS` | `45` | Outbound calls per op: the token mint, the Durable Object calls, every Drive read, listing, retry and delete, and the nonce consume of the dispatch. The default stays under the Workers Free plan's 50 |
| `MEDIA_BACKUP_MAX_WALL_SECONDS` | `25` | Wall time per op, counted from when the Worker received the request (the signature check and the nonce consume count). The token request, every Drive call and every Durable Object wait stop at it; what is left is `kept` (`budget`) or a `token` refusal |

**`media-backup-drive-read-token`.** Params `{}`. Success:
`{ok: true, op, accessToken, tokenType: "Bearer", expiresAt, serviceAccount,
scope: "https://www.googleapis.com/auth/drive.readonly"}`. Drive refuses this
token on DELETE, PATCH and both upload kinds (`403 insufficientPermissions`,
live proof r3-r6). It is for the runner's lookups, read-back checks and
restores. Failure: `{ok: false, op, detail}` with a fixed text.

**`media-backup-upload-session`.** Params (all required unless marked):

```text
{
  "sharedDriveId": "<Drive id>", "folderId": "<Drive id>" or null,
  "cellId": "<app cell id>", "siteId": "<app site id>",
  "cellSlug": "<cell slug>", "slug": "<site slug>",
  "requestId": "<request id>", "captureStartedAt": "2026-12-01T10:00:00.000Z",
  "retentionDays": 7,
  "kind": "part" | "manifest" | "full-archive",
  "partIndex": 3,              part only, 1 to 99999; else omitted or null
  "generationKind": "full",    manifest only: "full" or "incremental"
  "archiveDate": "2026-11-30", full-archive only
  "sizeBytes": 1048576
}
```

- Any other field is refused: no `appProperties`, `createdTime`, file id,
  name, parent or endpoint.
- The Worker resolves or creates `<folder>/<cellSlug>/<slug>/<YYYY>/<MM>/<DD>/`
  with the marks the runner uses (`dyMediaBackup=folder`, `dyFolderLevel`,
  `dyCellId` on the cell folder, `dySiteId` on the site folder). The date is the
  UTC date of `captureStartedAt`.
- The name is the runner's: `media-<slug>-<start>-<requestId>-part-NNNNN.zip`,
  `-manifest.jsonl` or `-full-<archiveDate>.tar.gz`.
- The marks: `dyMediaBackup` (the FILE kind: `part`, `manifest` or
  `full-archive`), `dyRequestId`, `dySiteId`, `dyRetentionDays`, plus
  `dyPartIndex` on a part and `dyKind` (the GENERATION kind: `full` or
  `incremental`) on a manifest.
- It records the session in the site's Durable Object before Google issues it
  (see the races below), then starts a resumable `files.create` with
  `X-Upload-Content-Length: sizeBytes`.
- Success: `{ok: true, op, uploadUrl, expiresAt, name, parentId,
  appProperties, sizeBytes, subrequestsUsed}`. `uploadUrl` is **secret**: chunk
  PUTs and status queries go to it with no `Authorization` header. It creates
  one new file and cannot change it after completion (live proof u2-u7, o1).
  It lives about one week (`expiresAt`). The runner must not write it into a
  log, an error, telemetry or a durable record.
- The first session of a request pins its day folder and its name stem (slug
  and `captureStartedAt`). A later session of the request lands in the pinned
  day folder after the writer checks it is still a marked day folder of the
  site, cell and date, even when its own lookup found another copy of that
  folder. A session with another stem is refused (`request-pinned`).
- Refusal: `{ok: false, op, code, detail}` with `code` one of
  `not-configured`, `token`, `destination`, `layout`, `request-fenced`,
  `request-cleanup-busy`, `request-pinned`, `folder-busy`, `session`,
  `budget`.

**`media-backup-delete`.** Every mode names the destination and owner:
`sharedDriveId`, `folderId` (or `null`), `cellId`, `siteId`, and at most 100
ids. The Worker reads everything itself with the deleter: it does not take an
age, a retention, a completion time or a request status from the job.

```text
{"mode": "generation", <destination>, "manifestFileId": "<id>",
 "witnessManifestFileId": "<id>", "fileIds": ["<part or full-archive id>", ...],
 "deleteManifest": true}
{"mode": "request", <destination>, "requestId": "<id>",
 "reason": "failed-request" | "duplicate-copy", "fileIds": ["<id>", ...]}
{"mode": "folder", <destination>, "folderIds": ["<day, month or year folder id>", ...]}
```

- Before any mode: the deleter must read the Shared Drive with
  `canDeleteChildren` (Manager) and see the configured folder. Otherwise the
  call is `{ok: false, code: "deleter-access"}` and nothing is deleted. This is
  what lets a later `404` mean "not in the drive" and not "not visible".
- Every file: not trashed, in the signed Shared Drive, one parent, and either
  flat in the configured folder (legacy) or under the marked
  cell/site/year/month/day folders, the site folder naming `siteId` and the cell
  folder naming `cellId` (the rules of the runner's `GenerationFileCheck`, plus
  the cell).
- **generation**: the target must be a manifest of `siteId`. The witness must
  be a different manifest of the same site, of another request, in the same
  destination (any cell folder of the site), with completed content, created
  after the target, and a FULL generation: `dyKind=full`, or, when it has no
  `dyKind`, a header line that shows version 1, or version 2 with
  `kind: "full"`. Anything else is a refusal. The required days are
  `max(MEDIA_BACKUP_RETENTION_FLOOR_DAYS, the target's dyRetentionDays)`, and
  the generation is kept until that many days after the witness's
  `createdTime`. Live proof t1 showed `createdTime` is the completion time of a
  resumable upload, not the session start, and an unfinished session has no
  file (u4, u8). Each listed file must be a `part` or `full-archive` of the
  target's request. The manifest goes last, only when `deleteManifest` is true,
  every listed file is deleted or gone, and a listing of its folder (trashed
  files included) shows no other file of the generation.
- **request**: only `part` and `full-archive` files of `requestId`, never a
  manifest, whose names are this request's names. A part is kept while a file
  named `<stem>-manifest.jsonl` sits in its folder or in the request's pinned
  day folder (by parent and exact name, trashed included; not the
  appProperties index). A listing with a next-page token or an entry without an
  id proves nothing: the file is kept (`incomplete-listing` or `unreadable`).
  Two request cleanups of one request never overlap: the second gets
  `cleanup-busy` for every file and sends the call again later. `failed-request` first
  fences the request in the site's Durable Object: no new upload session is
  issued for it afterwards, and the call keeps everything while a manifest
  session of the request can still complete. `duplicate-copy` deletes a copy
  only while another live copy with the same name and marks stays in the folder
  and is not named in the call; it holds manifest sessions of the request off
  while it runs.
- **folder**: only marked `day`, `month` and `year` folders of the signed
  site's layout, never `cell` or `site` folders. A folder goes only when a
  listing with trashed children shows it empty and no upload session into it can
  still complete. A non-empty folder is kept, so no delete is recursive.
- Delete: `DELETE files/<id>`, never trash. `204` is `deleted`. A `404` is
  followed by the deleter's own read: a second `404` is `gone`, a visible file
  is `kept` (`still-visible`). A refused or unreadable read is `kept`.
- Success: `{ok: true, op, mode, complete, results: [{id, outcome, code,
  reason}], subrequestsUsed}`. Generation mode adds `manifest` (one more such
  entry) and `retention: {requiredDays, witnessCompletedAt, eligibleAt}` (or
  `null`). `outcome` is `deleted`, `gone` or `kept`. A kept entry's `code` is
  one of `batch-limit`, `budget`, `unreadable`, `not-in-destination`, `marks`,
  `trashed`, `target-manifest`, `witness`, `retention`, `manifest-exists`,
  `manifest-session-live`, `cleanup-busy`, `incomplete-listing`,
  `no-kept-copy`, `session-live`, `not-empty`,
  `protected-folder`, `files-remain`, `delete-refused`, `still-visible`.
  `complete` is true only when every entry is `deleted` or `gone`. Send the
  kept ids again to retry; a retry never widens the targets.
- Failure before any target: `{ok: false, op, mode, code, detail}` with `code`
  `not-configured`, `token` or `deleter-access`.

**Races with publication.** An upload session lives about a week. The upload
op records each session in the site's Durable Object
(`media-backup-site:<siteId>`) before Google issues it: a manifest session
under its request, every session under its day, month and year folders. The
request cleanup and the folder delete check the same record first. Whichever
runs second sees the first: a cleanup waits out a live manifest session (and
reports `manifest-session-live`), and a folder with a live session is kept
(`session-live`). A fenced request gets no new session (`request-fenced`).
The record also pins the request to one day folder and one name stem, so two
overlapping first sessions that each created a copy of a missing day folder
still put every file of the request (and its manifest) in one folder. A
request cleanup holds the request until it ends, so two cleanups cannot each
keep the copy the other deletes.

**Replay protection.** The three ops spend their nonce in one of 256
NonceStore shards (`dirb-nonce:<00..ff>`, a hash of the nonce), not the
agency-wide `dirb-nonce` singleton: the runner asks for one upload session per
file, and one object for every site and cell of the agency would serialize
them. `/actuate`, `/media/backup-actuate` and the onboarding proof pick the
same shard for a job, so a job is still single-use across the routes. Every
other op keeps the singleton.

**Cost.** Each upload session costs about 7 to 12 Worker subrequests (a token,
up to five folder lookups, a creation only for a new folder, one Durable Object
call, one session start; plus 2 to 4 folder reads when its own lookup found
another copy of the request's pinned day folder). A delete costs a token, 1 to 2 access reads, the
guard reads (about 1 to 3 per file, with the folder chain read once per op),
and one DELETE per file, plus one more read after a `404`; a request cleanup
adds two Durable Object calls and one more manifest lookup when a file is not
in the pinned folder. The runner's bytes
go straight to Google: the Worker buffers no file content. The Durable Object
keeps one small row per request and per layout folder, for about one week past
the session's expiry.

**Mandatory later removal.** `media-backup-drive-token` still hands the runner
a full-scope Drive token of `GCP_SERVICE_ACCOUNT_KEY`. The security goal of
doubleyoup#1520 is not met while it exists. After every cell runs the new
runner, remove the op from `src/dispatch-verify.ts`, `src/ops.ts`,
`src/index.ts` (`MEDIA_BACKUP_ACTUATE_OPS`), the app's signing twin and this
README, and take the Content manager role off the old account on the backup
Shared Drive.

**Backup full-archive read (v1).** `media-backup-full-archive-read`
(agency-orchestrator#133, hub#892) lets the backup runner copy a site's newest
Tier-2 full archive (files and DB, written by the storage tier's daily job)
next to its media on the agency's Shared Drive. The Worker reads its own
Tier-2 store with its own `S3_*` secrets; no credential leaves the Worker.

- Params: `slug` follows the platform site-slug rule (lowercase letters,
  digits and hyphens, no `/` and no `.`). `ttlSeconds` is an integer from 60
  to 3600. No other field is accepted: the bucket is always the Worker's
  `S3_BUCKET` (never `S3_BACKUP_BUCKET`, never a caller value).
- The Worker lists `<slug>/` with ListObjectsV2 (following continuation
  tokens, at most 20 pages of 1000 keys) and keeps only
  `<slug>/YYYY-MM-DD-full.tar.gz` and `<slug>/YYYY-MM-DDTHHMMSSZ-full.tar.gz`.
  A DB dump (`-db.sql.gz`), another slug and any other key do not count. It
  picks the newest by `LastModified`, checks with a HEAD that its key can read
  that object, and presigns a GET of exactly that key. It uses path style
  (`<S3_ENDPOINT>/<bucket>/<key>`) when `S3_ENDPOINT` is set (R2, MinIO,
  Wasabi) and virtual-hosted AWS (`<bucket>.s3.<S3_REGION>.amazonaws.com`)
  when it is not.
- Success: `{ok: true, op, found: true, key, size, etag, lastModified, url,
  expiresAt, ttlSeconds}`. No full archive: `{ok: true, op, found: false}`.
- Refusal: `{ok: false, op, reason, detail}` and one Worker log line.
  `reason` is `tier2-not-configured` when `S3_ACCESS_KEY_ID`,
  `S3_SECRET_ACCESS_KEY` or `S3_BUCKET` is unset, and `tier2-unreadable` when
  the store refuses the list or the read (for example a `403` for a key that
  may only write), cannot be reached, or holds more keys under `<slug>/` than
  the page bound. `detail` carries the HTTP status and the S3 error code only,
  never a secret or the provider's message.
- Scope: the `S3_*` key must be allowed to list the bucket and read objects
  (`s3:ListBucket` and `s3:GetObject` on AWS). A key that may only write gets
  `tier2-unreadable`.
- The URL reads the archive until it expires. Treat it like a credential: the
  caller must not write it into an error, telemetry, a durable job or a replay
  record.
- `npm run proof:media-backup-full-archive-read -- <scratch slug>` proves it
  against the agency's own store, with the `S3_*` values in the environment.

`npm run proof:media` proves the R2 behaviour this relies on against a scratch
bucket: see [PROOF-MEDIA.md](PROOF-MEDIA.md). `npm run proof:media-backup-read`
proves the read-only and prefix limits of the backup read credential (same
file).

### Restore write credential (`media-restore-write-credential`)

agency-orchestrator#242 (hub#896): the platform media backup runner restores a
site's media into its R2 bucket with no person present and with no long-lived
secret on the backup VM. It no longer needs the site's
`DOUBLEYOUP_MEDIA_SITE_TOKEN`. A restore is add-only by default; with
"Replace existing files" it also overwrites the files that differ. Nothing is
ever deleted.

- **The op.** A signed job through `POST /media/backup-actuate` (or
  `/actuate`). Params: `bucket` is a `doubleyoup-media-<prefix>` bucket,
  `mode` is `add` or `replace`, `ttlSeconds` is an integer from 60 to 3600. Any
  other field is refused.
- **The check before a token.** The Worker resolves its own R2 identity
  (`R2_PROVISION_API_TOKEN`, pinned to `R2_EXPECTED_ACCOUNT_ID` when set) and
  reads the bucket on the Cloudflare API. A bucket outside that account, or an
  identity that cannot be resolved, is refused with one Worker log line and no
  token: `{ok: false, op, bucket, reason, detail}`, where `reason` is
  `bucket-not-in-account`, `store-unreachable` or `media-api-not-configured`
  (no usable `MEDIA_SITE_SECRET`).
- **Success.** `{ok: true, op, bucket, mode, token, expiresAt}`.
- **The token.** `base64url(JSON {bucket, mode, exp}) + "." +
  base64url(HMAC-SHA256)`, under a key derived with HKDF-SHA256 from
  `MEDIA_SITE_SECRET` with its own salt and info string. The Worker checks it
  with no storage. A site credential is an HMAC under the secret itself, so a
  site credential cannot pass as a restore token, and a restore token cannot
  pass as a site credential. Rotating `MEDIA_SITE_SECRET` invalidates every
  open restore token too. The Worker never logs the token; the runner must not
  write it into an error, telemetry, a durable job or a replay record.
- **What it opens.** `Authorization: Bearer <token>` on its own bucket only,
  until `exp`:
  - `/media/sign-put`: an `add` or a `replace` token. The PUT stays
    create-once (`if-none-match: *`), so R2 answers 412 for a key that exists.
  - `/media/replace`: a `replace` token only. The old object still goes to
    `trash/` first, under the key lease and the pending-delete quarantine.
  - `/media/delete`, `/media/rename` and `/media/list` refuse every restore
    token (`403`).
  - Another bucket, an expired token or a token whose MAC does not match:
    `401`.
- **Refresh.** There is none. A restore that runs longer than the TTL asks for
  a new token with a new signed dispatch.
- **Rate.** Restore-token requests count in their own Durable Object instance
  (`media-restore-rate:<bucket>`), never in the site's `media-rate:<bucket>`,
  so a restore never uses up the live site's upload budget. The limit is 600
  requests a minute per bucket. One object costs one request, so 600 a minute
  is about 36,000 objects an hour: a 500k-object restore takes about 14 hours.
  The limit is not higher because every `/media/*` request from one IP also
  counts in the per-IP limit of 1200 a minute (see the rate-limit table in
  [IP lock](#ip-lock-hub837)), and the runner calls from the cell's egress IP,
  the same IP as the cell's sites. 600 leaves the other half of that per-IP
  budget to the live sites. A refused token is not counted.
- **Which buckets work.** Only a bucket in the Worker's own R2 account. A
  Worker-mode site's bucket is there by construction. A key-mode site
  (hub#43) works when its bucket is in the agency's account (the
  `r2-site-key-install` path); a key-mode site whose media is still on the
  platform's R2 account is refused with `bucket-not-in-account`.
- `npm run proof:media-restore-write-credential -- <scratch bucket>` proves it
  against a scratch bucket in the agency's account (see
  [PROOF-MEDIA.md](PROOF-MEDIA.md)).

## R2 bucket rules read (`r2-bucket-rules-read`)

agency-orchestrator#169 (hub#986): a read-only signed `/actuate` op that
returns the lock and lifecycle rules of one R2 bucket in your account. It uses
`R2_PROVISION_API_TOKEN` and the same account check as the media ops: the
token's account must be `R2_EXPECTED_ACCOUNT_ID`. Every Cloudflare call is a
GET, also the credential check. It never writes a rule.

Params: exactly `{ "bucket": "<name>" }`. Any other key is refused. `bucket`
is any general R2 bucket name, not only a media bucket: 3–63 characters,
lowercase letters, digits and hyphens, a letter or digit at both ends
(`isValidR2BucketName` in `src/dispatch-params.ts`; the validator is
`validateR2BucketRulesReadParams` in `src/dispatch-params-r2-bucket-rules.ts`).

Cloudflare calls, in order: `GET /accounts?per_page=1` and
`GET /accounts/{account}/tokens/verify` (cached), then
`GET /accounts/{account}/r2/buckets/{bucket}`, `.../lock` and `.../lifecycle`.

Success:

```json
{
  "ok": true,
  "op": "r2-bucket-rules-read",
  "bucket": "agency-backups-01",
  "exists": true,
  "lockRules": [
    { "id": "a", "prefix": "trash/", "enabled": true,  "condition": { "type": "Age", "maxAgeSeconds": 2592000 } },
    { "id": "b", "prefix": "legal/", "enabled": true,  "condition": { "type": "Date", "date": "2027-01-01T00:00:00.000Z" } },
    { "id": "c", "prefix": "",       "enabled": false, "condition": { "type": "Indefinite" } }
  ],
  "lifecycleRules": [ { "id": "...", "enabled": true, "...": "as Cloudflare returned it" } ]
}
```

- `exists:false` with two empty lists: the bucket metadata GET returned 404.
  The rule endpoints are not read then.
- `prefix` is `""` when the rule covers the whole bucket.
- Disabled rules are returned with `enabled:false`. Each lifecycle rule is
  passed through unchanged; it must have a string `id` and a boolean `enabled`.
- Failure: `{ "ok": false, "op": "r2-bucket-rules-read", "bucket", "detail" }`.
  A missing or refused token, an account mismatch, a permission refusal (401
  or 403), another HTTP error, a transport error, a 404 from a rule endpoint
  of an existing bucket, or an answer or rule this Worker does not understand
  (for example an unknown lock condition type) is a failure. It is never
  reported as an empty rule list.

## Backup bucket lock (`backup-bucket-lock`)

agency-orchestrator#181 (hub#987): a signed `/actuate` op that creates the
Worker's Tier-2 backup bucket (`S3_BUCKET`) when it is missing and sets one
owned bucket-lock (WORM) rule on it. It uses `R2_PROVISION_API_TOKEN` and the
same account check as the media ops. It never touches Tier-1: restic must
delete its own lock objects and prune, so a lock breaks it (hub#64).

Params: exactly `{ "bucket": "<name>" }` (`validateBackupBucketLockParams` in
`src/dispatch-params-backup-lock.ts`). The op refuses, with no Cloudflare call:

- a `bucket` that is not `S3_BUCKET`;
- a `bucket` that is the Tier-1 bucket: `S3_BACKUP_BUCKET`, or `S3_BUCKET`
  itself when `S3_BACKUP_BUCKET` is not set (Tier-1 then shares the bucket).

It answers `code: "not-r2"`, with no Cloudflare call, when `S3_ENDPOINT` is
unset or is not `https://<account>.r2.cloudflarestorage.com`. It refuses when
the endpoint's account is not the token's account.

The owned rule is `doubleyoup-backup-lock`, with the values of
`BACKUP_BUCKET_LOCK_DEFAULT` in `src/actuate-backup-lock.ts`: enabled, prefix
`""` (the whole bucket), `{ "type": "Age", "maxAgeSeconds": 2592000 }` (30
days). The lock write is a read-modify-write: every rule with another id is
kept, and nothing is written when the owned rule is already right. It never
removes a rule and never shortens a retention: an owned rule with a longer
retention is left as it is (`unchanged`), and an enabled owned rule that it
cannot compare (a `Date` condition, or a longer retention on another prefix)
is a failure with no write.

Cloudflare calls, in order: `GET /accounts?per_page=1` and
`GET /accounts/{account}/tokens/verify` (cached), then
`POST /accounts/{account}/r2/buckets`, `GET .../r2/buckets/{bucket}/lock`
and, only on a change, `PUT .../r2/buckets/{bucket}/lock`.

Success:

```json
{
  "ok": true,
  "op": "backup-bucket-lock",
  "bucket": "agency-backups-01",
  "bucketCreated": false,
  "ruleId": "doubleyoup-backup-lock",
  "change": "created",
  "others": 1
}
```

- `bucketCreated`: true when this run created the bucket.
- `change`: `created` (no owned rule before), `updated` (the owned rule was
  wrong and was replaced), `unchanged` (no lock write).
- `others`: the number of lock rules with another id, kept as they were.
- Not R2: `{ "ok": false, "op": "backup-bucket-lock", "bucket", "code": "not-r2", "detail" }`.
- Failure: `{ "ok": false, "op": "backup-bucket-lock", "bucket", "detail" }`.
  A refusal, a missing or refused token, an account mismatch, or a Cloudflare
  error on the create, the lock read or the lock write is a failure. The
  detail says whether the bucket was created before the failure.

## Software inventory (`software-inventory-get`)

app#236 (Zero Wire): a read-only signed `/actuate` op. It fetches the software
inventory report (app `docs/zero-wire-interfaces.md` §3) of one registered cell
node and returns it to the app. The app builds the params from its node registry;
the Worker checks their shape with the twin validator
(`src/dispatch-params-software-inventory.ts`).

- A web node with a public agent: `GET https://<agentUrl host>/software-inventory`
  with that host's bearer. Timeout 80 s.
- A private node (the data node): `GET https://<relay host>/software-inventory/relay?target=<private IPv4>`
  through its own cell's web agent, with the relay's bearer and the target's
  bearer (`X-Inventory-Target-Bearer`). The relay itself refuses a target outside
  its cell. Timeout 35 s.

The job names no path, command, port or free URL. Redirects are refused, the
answer is capped at 2 MiB, and the report must be schema version 1 with a
boolean `complete` and a `packages` list. Tokens are never in a result or a log.

- Success: `{ "ok": true, "op": "software-inventory-get", "cellNodeId", "nodeName", "route": "direct" | "relay", "report" }`.
  An empty inventory is a success with an empty `packages` list.
- Failure: `{ "ok": false, "op": "software-inventory-get", "cellNodeId", "nodeName", "route", "reason", "httpStatus", "relayError", "detail" }`,
  `reason` one of `not-configured`, `unreachable`, `timeout`, `redirect-refused`,
  `agent-refused`, `relay-refused`, `too-large`, `malformed-report`. A failure
  has no `report`, so it is never read as an empty inventory.

### Where the credentials come from

agency-orchestrator#182. The Worker reads every bearer of this op from the one
`SOFTWARE_INVENTORY_CREDENTIALS` secret. It does not derive them, and the signed
job carries none. Each value is a token that the node already has. The
orchestrator derives these tokens for each cell (HKDF-SHA256 of its own master
key, with the cell's account, project and region as salt), and boot installs them:

| Node role | Where it is used in the secret | The token on the node |
|---|---|---|
| web (also the relay of its cell) | `agents["<web agent host>"]` | `CELL_AGENT_TOKEN` in `/etc/doubleyoup/cell-agent.env` (root, 0600), from `DY_CELL_AGENT_TOKEN` |
| file | `agents["<file agent host>"]` | `CELL_AGENT_TOKEN` in `/etc/doubleyoup/cell-agent.env` (root, 0600), from `DY_CELL_AGENT_TOKEN` |
| gateway | `agents["<gateway agent host>"]` | `CELL_AGENT_TOKEN` in `/etc/doubleyoup/cell-agent.env` (root, 0600), from `DY_CELL_AGENT_TOKEN` |
| data | `relayTargets["<web agent host of the same cell>"]["<data private IPv4>"]` | `DY_METRICS_TOKEN` in `/etc/doubleyoup/node-metrics.env` (root, 0600), from `DY_NODE_METRICS_TOKEN` |

Boot installs nothing new for this op. Each bearer has 16 to 512 characters
from `A-Za-z0-9._~+/=-` (the orchestrator's tokens are 64 hex). A value outside
that grammar counts as missing.

Why not a Worker-side derivation like the host-agent token
(`HOST_AGENT_MASTER_KEY`): the cell tokens come from the orchestrator's master key
and the cell identity, and the Worker holds neither. A Worker-owned key would put
a second token on every node and a new secret class in boot.

The relayed read sends the data node's bearer only in its one request, as
`X-Inventory-Target-Bearer`, to the relay of its own cell. The relay passes it on
STDIN to its fixed helper, uses it for one `GET /software-inventory` on port 9440
of the target, and stores and logs nothing of it (infra#135).

A missing entry is `not-configured`, and nothing is sent. A refused bearer is
`agent-refused` (or `relay-refused` for the relay) with HTTP 401 and a detail
that names the host's entry to fix. A failed node never hides the report of
another node: each node is its own op call.

Cost: one Worker invocation and one subrequest per node per collection.

`cloudrun-service-get` also returns `revision` (the latest **ready** revision)
and `imageDigest` (`sha256:<64 hex>` from that revision's container status, or
`null`). It is one more Cloud Run GET when the service has a ready revision. The
image tag is never taken as a digest.

## GCP disk ops (agency-orchestrator#208)

Three ops let the platform see a cell node's disks and grow one in place. They
run with the agency's own `GCP_SERVICE_ACCOUNT_KEY`.

- `gcp-instance-disks-get {project, zone, instance}`: read-only. For each
  attached disk it returns `name`, `boot`, `deviceName`, `type` (`pd-balanced`,
  `pd-ssd`, `pd-standard` or `other`, with the raw `typeName`), `sizeGb` and
  `users` (instance names).
- `gcp-disk-quota-get {project, region, diskType}`: read-only. It reads
  `regions.get` and returns `metric`, `region`, `limit`, `usage` and `freeGb`.
  `pd-balanced` and `pd-ssd` use `SSD_TOTAL_GB`; `pd-standard` uses
  `DISKS_TOTAL_GB`. Another disk type is refused. A quota entry that is missing,
  listed twice or not a number fails the op: it never reports free space it did
  not read.
- `gcp-disk-resize {project, zone, instance, disk, newSizeGb}`: grows one disk.
  It reads the disk and refuses (`refusal: "not-attached"`) when the disk is not
  attached to that instance in that zone. An equal size answers `outcome:
  "unchanged"` with no other call, so a repeat converges. A smaller size is
  refused (`refusal: "not-larger"`): a persistent disk cannot shrink. Then it
  reads the regional quota again and refuses (`refusal: "quota"`) before any
  write when the growth is larger than the free quota; the answer carries the
  quota and `largestFittingSizeGb`. Otherwise it calls `disks.resize` and waits
  once (up to about two minutes) on the zone operation. An answer with
  `unconfirmed: true` means Google accepted the resize but the wait did not
  confirm it: send the same params again.

`gcp-instance-create` also takes an optional `bootDiskGb` (an integer, 10 to
65536). It sets the boot disk's `initializeParams.diskSizeGb`. Without it the
request body is unchanged and the boot disk gets the image's default size.

IAM: the agency's service account needs `compute.disks.get`,
`compute.disks.resize`, `compute.regions.get` and `compute.zoneOperations.get`
(and `compute.instances.get` for `gcp-instance-disks-get`). This Worker grants
nothing; the agency's role must already hold them.

Cost: no new per-site resource. A grow adds disk spend that the agency pays in
its own project.

## Gateway address move (hub#1253)

`gcp-gateway-address-move {project, zone, address, addressName, from, to, compareOnly?}`
is the address step of the gateway rebuild (`planning/gateway-rebuild-cutover.md` in the hub). It detaches the
reserved external address from `from`, attaches it to `to`, and stops `from`. It is bound to one address and two
instances of the key's own project and zone.

- **Reserved-address guard.** It reads the address by `addressName` first and requires an `EXTERNAL` reservation
  whose IP equals `address`, held by `from` (a move is due), by `to` (already moved), or by nothing (an earlier run
  stopped between the detach and the attach). Any other holder, an ephemeral address (no reservation) or another IP
  is refused with nothing written (`outcome: "refused"`), because detaching an ephemeral address releases it.
- **Converges.** The address already on `to` with `from` stopped answers `outcome: "already-done"`. A run that
  stopped half-way resumes from the live state; the address stays reserved between steps.
- **`compareOnly: true`** reads and calls `instances.testIamPermissions` for each write a real run would make, and
  answers `would-move`, `already-done` or `refused` (with `missingPermissions`). It writes nothing. A `to` that
  does not exist yet is reported as `toState: "absent"` (not a refusal), so the platform can run it before it builds
  the replacement. An older Worker refuses the unknown param, so a dry run can never move an address.
- **IAM** the agency's service account needs: `compute.addresses.get`, `compute.instances.get`,
  `compute.instances.deleteAccessConfig`, `compute.instances.addAccessConfig`, `compute.instances.stop`,
  `compute.subnetworks.useExternalIp` and `compute.zoneOperations.get`. This Worker grants nothing.

`gcp-instance-get` also answers `tags`: the VM's network tags in Google's order, `[]` for none, `null` when not
found or when Google's answer is not a shape the Worker understands. It is read-only and takes no new param.

## Local dev

```
cp .dev.vars.example .dev.vars   # fill in real values (git-ignored)
npm run dev                      # wrangler dev
npm test                         # vitest — validators, token exchange, signed dispatch and the op families (mocked fetch), plus the nonce store and session gate under workerd
npm run typecheck                # tsc --noEmit
```

## What this Worker is (and isn't)

- It's a **Cloudflare Worker** (`wrangler dev` / `wrangler deploy`), not a Node
  service — no server process, no queue, no database.
- Worker-native only: **`fetch` + Web Crypto** (`crypto.subtle`). No AWS/GCP
  SDKs. The SigV4 signer (S3) and the RS256 JWT-bearer mint (GCP) are
  hand-rolled against Web Crypto.
- The Direction-B signed handshake (our app → this Worker) is **live**: `POST
  /actuate` verifies an ed25519 signature + a single-use nonce before running any
  op in `DISPATCH_OP_REGISTRY` (`src/ops.ts`). The ops cover R2 media, DNS,
  cache, WAF, custom hostnames, Cloudflare tunnels, Workers routes and the
  branded-media `HOSTMAP`, the edge session gate, `wp-cli`, SSH keys and DB
  export/import on the cell, and the cell's Google Cloud resources (instances,
  networks, subnets, firewalls, addresses, routers and NAT, snapshots, quota and
  Cloud Run). `/validate`
  and `/complete` stay agency-triggered.
