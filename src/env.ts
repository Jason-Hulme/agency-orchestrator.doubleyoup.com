// The Worker's runtime bindings — plain `[vars]` (public config) and secrets
// (set with `wrangler secret put`, NEVER committed). Everything an agency
// connects during onboarding lands here as a Cloudflare secret in THEIR own
// account; this Worker never persists a credential anywhere else.
//
// Optional-marked fields are the agency service credentials: a validator for a
// credential that isn't set reports a clear "not configured" result rather than
// throwing, so an agency can bring services online one at a time and watch each
// go green.
export interface Env {
  // ── Public config (wrangler.toml [vars]) ──────────────────────────────────
  // Our control-plane app base URL, e.g. "https://hosting.aireply.ai".
  APP_BASE_URL: string;

  // ── Direction-B replay protection (Durable Object binding) ────────────────
  // The single-use nonce store that makes a signed /actuate job actuatable at
  // most once (see src/nonce-store.ts). Declared in wrangler.toml and auto-
  // provisioned by `wrangler deploy` in whichever account runs it — it needs
  // NO per-account id, preserving the identical-config-per-agency model. Durable
  // Objects require the Workers Paid plan on the deploying account.
  NONCE_STORE: DurableObjectNamespace<import("./nonce-store.js").NonceStore>;

  // ── Direction-A OAuth2 client credentials (secrets) ───────────────────────
  // Issued by our app at onboarding. Exchanged for a short-lived access token
  // (client_credentials grant) that authenticates this Worker's calls back to us.
  // planning/49 Phase 4 (I3): DY_CLIENT_SECRET is ALSO the root of each session gate's minter caller key
  // (src/session-gate/caller-key.ts; at least 32 characters, app issues 43). After it changes, the minter
  // refuses each gate's calls until edge-gate-deploy runs again for that gate. It is not secret from our
  // app: app-client.ts sends it to app's /oauth/token on every token exchange.
  DY_CLIENT_ID: string;
  DY_CLIENT_SECRET: string;

  // ── Direction-B signed-dispatch verification (secret) ─────────────────────
  // The agency's OWN ed25519 PUBLIC key (SPKI PEM) — the public half of the
  // per-account keypair our app generated at onboarding (Account.signingKeyPublic).
  // Used ONLY to verify the signature on inbound POST /actuate jobs: the platform
  // (orchestrator) hands this Worker a job signed with the matching PRIVATE key,
  // which never leaves our app. Set with `wrangler secret put DY_SIGNING_PUBLIC_KEY`
  // (value = the account's signingKeyPublic). Unset => /actuate fails closed
  // (verification is impossible, so nothing is actuated).
  DY_SIGNING_PUBLIC_KEY?: string;

  // agency-orchestrator#79: the agency operator's proof for POST /validate, GET /whoami and POST
  // /complete. The operator chooses it (at least 32 characters, e.g. `openssl rand -hex 32`), sets it
  // with `wrangler secret put DY_SETUP_SECRET` and types it on the setup page, which sends it as
  // `Authorization: Bearer <secret>`. Unset or shorter => those routes accept only a signed
  // control-plane job (src/onboarding-auth.ts).
  DY_SETUP_SECRET?: string;

  // ── hub#837: the IP lock (src/ip-lock.ts) ─────────────────────────────────
  // The platform's egress IPs, comma separated (wrangler.toml [vars]). /actuate, /health and the
  // onboarding routes accept these callers.
  PLATFORM_IPS?: string;
  // The agency's own admin IPs (secret): IPv4, IPv6 or CIDR, comma separated. The setup page, its
  // onboarding calls and /enroll-host accept these callers. Setup cannot complete while it is empty.
  ALLOWED_ADMIN_IPS?: string;
  // Optional SECRET, never a wrangler.toml [vars] entry (a var is reset by every deploy, hub#1291). Unset means `log`.
  // `log` (default; also for an unset or unknown value) only logs a miss. `enforce` answers a miss with a bare 404.
  // Turn on: deploy this build first, then put the secret IP_LOCK_MODE with the value `enforce`.
  // Go back to `log`: delete the secret.
  IP_LOCK_MODE?: string;
  // Holds one value: the cell egress IPs with a version and an update time, written by the signed op
  // ip-lock-cell-ips-set. /media/* accepts these callers. Declared in wrangler.toml without an id, so
  // `wrangler deploy` provisions it in each agency account.
  IP_LOCK?: KVNamespace;

  // ── hub#840: the per-IP rate limit before auth (src/caller-rate-limit.ts) ──
  // Workers Rate Limiting bindings, one per limit class, declared as [[ratelimits]] in wrangler.toml.
  // Optional in the type so a fork that has not taken the new wrangler.toml yet keeps working (no limit).
  // setup: POST /validate, GET /whoami, POST /complete, POST /enroll-host (10 / 60 s per IP).
  CALLER_LIMIT_SETUP?: RateLimit;
  // actuate: POST /actuate (600 / 60 s per IP).
  CALLER_LIMIT_ACTUATE?: RateLimit;
  // site: POST /media/* and POST /agent-cli/* (1200 / 60 s per IP).
  CALLER_LIMIT_SITE?: RateLimit;
  // sessionMcp: POST /mcp (600 / 60 s per IP and session token hash, agency-orchestrator#203).
  CALLER_LIMIT_SESSION_MCP?: RateLimit;
  // sessionMcpIp: POST /mcp, counted per IP only (6000 / 60 s). It stops a flood of random tokens from one IP.
  CALLER_LIMIT_SESSION_MCP_IP?: RateLimit;

  // ── Agency service credentials (secrets) ──────────────────────────────────
  // Google Cloud service-account key — the entire downloaded JSON as one string.
  // Probed read-only by /validate (validators.ts::validateGCP), and used by the
  // Direction-B `gcp-*` actuators (src/actuate.ts: gcp-instance-create,
  // gcp-network-create, gcp-firewall-create, gcp-address-create,
  // gcp-router-nat-create, the gcp-*-get/list reads, the gcp-*-delete teardown
  // ops, and the planning/47 update ops gcp-instance-set-metadata /
  // gcp-instance-restart) to mint a FULL
  // cloud-platform-scoped token and create Compute Engine resources in the
  // agency's own project (every op is pinned to the key's own project_id). The
  // key never leaves this Worker; only the short-lived token it mints reaches
  // Google, in an Authorization header.
  GCP_SERVICE_ACCOUNT_KEY?: string;

  // ── agency-orchestrator#274 (doubleyoup#1520): the two media backup Drive identities (secrets) ──
  // Each is the whole downloaded key JSON of its OWN service account, and the two must be different accounts.
  // Neither key, nor any token minted from it, leaves this Worker.
  //   WRITER:  Contributor on the backup Shared Drive. media-backup-upload-session creates the layout folders and
  //            starts one new-file upload session with it; media-backup-drive-read-token mints drive.readonly from it.
  //   DELETER: Manager on the backup Shared Drive (a Content manager cannot permanently delete a Shared Drive item:
  //            Drive answers 404). Only media-backup-delete uses it, after its own guard reads.
  // The legacy media-backup-drive-token op keeps using GCP_SERVICE_ACCOUNT_KEY until its mandatory removal.
  MEDIA_BACKUP_DRIVE_WRITER_KEY?: string;
  MEDIA_BACKUP_DRIVE_DELETER_KEY?: string;
  // Optional agency limits of the same ops (whole numbers; an invalid value refuses the op). A signed job cannot change
  // them. Set them as secrets so a redeploy keeps them.
  //   MEDIA_BACKUP_RETENTION_FLOOR_DAYS  the least days a generation stays after a newer full generation completed
  //                                      (default 3). A generation's own dyRetentionDays can only raise it.
  //   MEDIA_BACKUP_DELETE_MAX_TARGETS    files or folders handled per delete call (default 10, at most 100).
  //   MEDIA_BACKUP_MAX_SUBREQUESTS       outbound calls per op, token mint and nonce-store calls included (default 45,
  //                                      under the Workers Free plan's 50).
  //   MEDIA_BACKUP_MAX_WALL_SECONDS      wall time per op (default 25).
  MEDIA_BACKUP_RETENTION_FLOOR_DAYS?: string;
  MEDIA_BACKUP_DELETE_MAX_TARGETS?: string;
  MEDIA_BACKUP_MAX_SUBREQUESTS?: string;
  MEDIA_BACKUP_MAX_WALL_SECONDS?: string;

  // S3 (or any S3-compatible store, e.g. R2 via S3_ENDPOINT). Probed by /validate's
  // write probe, and used by the Direction-B `db-export` actuator to PRESIGN a
  // single-object PUT URL the agency's cell uploads a DB dump to — the credential
  // itself never leaves this Worker (only the derived, short-lived URL reaches the cell).
  // ONE deliberate exception (planning/47): `gcp-instance-set-metadata` substitutes
  // these values into a cell node's startup script in place of the fixed
  // `@@DY_T1_S3_BUCKET@@` / `@@DY_T2_S3_*@@` placeholders, so the node's backup runners
  // can write to the agency's own store. The values go ONLY into that node's instance
  // metadata in the agency's own GCP project — never back to the platform, which never
  // holds them.
  S3_ACCESS_KEY_ID?: string;
  S3_SECRET_ACCESS_KEY?: string;
  S3_REGION?: string;
  S3_BUCKET?: string;
  // Optional: a custom S3 endpoint (R2 / MinIO / Wasabi …). When set the
  // validator uses path-style addressing against it; when unset it targets AWS.
  S3_ENDPOINT?: string;
  // Optional (hub#64): a SECOND bucket, used by Tier-1 (restic) only. Tier-1 and Tier-2
  // want opposite things from a bucket — restic needs DELETE (it removes its own per-run
  // lock object, and `forget`/`prune` retention is implemented entirely by deleting),
  // while Tier-2 is a write-once full whose whole purpose is to survive a compromised
  // credential and therefore wants a retention/lock policy. UNSET falls back to S3_BUCKET,
  // which is the pre-hub#64 behaviour (both tiers in one bucket); set it to an UNLOCKED
  // bucket to split them. Same credential either way: S3_ACCESS_KEY_ID /
  // S3_SECRET_ACCESS_KEY / S3_REGION / S3_ENDPOINT cover both buckets.
  // It is the bucket NAME, not a URL. Setting it to the "S3 API" URL the R2 dashboard
  // shows has happened on a live Worker; gcp-instance-set-metadata now refuses that
  // shape rather than splicing a URL into the node's backup repository path.
  S3_BACKUP_BUCKET?: string;

  // Stripe secret key (the agency's own account — used for the subscription).
  STRIPE_SECRET_KEY?: string;

  // Cloudflare ACCOUNT-owned custom API token (created under Manage Account →
  // Account API Tokens in the agency's own account — NOT My Profile → API
  // Tokens, which fails) with "Workers R2 Storage: Edit" + "Account API
  // Tokens: Edit" — used by the platform to create per-site R2 media buckets
  // and mint per-site scoped keys in the agency's account. High-privilege:
  // set only as a Worker secret, never in wrangler.toml [vars].
  R2_PROVISION_API_TOKEN?: string;

  // Cloudflare API token for the agency's OWN zones — Zone:DNS:Edit + Zone:Read +
  // Zone:Cache Purge + Zone → Cache Rules: Edit + "Zone WAF Write" (Zone → WAF → Edit in the
  // token editor) on the zone(s) the platform may manage.
  // Used by the Direction-B actuators (src/actuate.ts): `dns-record-upsert` (create/update
  // DNS records), `cache-purge` (purge a zone's cache), `cache-rule-upsert` (the "edge page
  // cache" Cache Rules), `waf-rule-upsert` (the edge-defense WAF baseline + the opt-in Cloudflare
  // Managed Ruleset) and `waf-edge-sync` (that baseline plus the xmlrpc rule, the packed ban rules
  // and the two http_ratelimit rules, in one pass; "Zone WAF Write" covers the rate-limit phase
  // too), all through this Worker, so the platform never needs
  // direct access to the agency's Cloudflare zones. Also probed read-only by /validate
  // (validators.ts::validateCfDns, including Cache Rules and WAF read probes); the edit + purge
  // scopes are exercised for real on first use. Set only as a Worker secret, never in [vars].
  // hub#46: the custom-hostname ops (src/actuate-custom-hostname.ts) use this SAME token, which then also
  // needs "SSL and Certificates: Edit" on the zone named by CF_CUSTOM_HOSTNAME_ZONE below.
  // hub#133: the branded-media ops (src/actuate-branded-media.ts) use this SAME token too, which then
  // also needs "Workers Routes: Edit" on the agency zone and the account's "Workers KV Storage: Edit".
  // doubleyoup#789: the read-only `zone-cache-stats` op (src/actuate-zone-cache-stats.ts) uses this SAME
  // token, which then also needs "Zone → Analytics → Read" on every selected zone.
  CF_DNS_API_TOKEN?: string;

  // hub#133: the script name of the agency's media Worker. worker-route-upsert points every media route
  // at THIS script; a signed job never names one. Unset => "doubleyoup-media".
  MEDIA_WORKER_SCRIPT?: string;

  // hub#133: the id of the KV namespace the media Worker binds as HOSTMAP. media-hostmap-upsert / -delete
  // write ONLY this namespace. Unset => the account's namespace titled "HOSTMAP" (looked up on each call).
  MEDIA_HOSTMAP_KV_ID?: string;

  // hub#133: the Cloudflare account id (32 hex) of the agency's media Worker and its HOSTMAP namespace.
  // CF_DNS_API_TOKEN can see more than one account, so the HOSTMAP ops never guess: set => only this
  // account; unset => the token's ONLY account, and a token that sees two or more accounts is refused.
  MEDIA_ACCOUNT_ID?: string;

  // hub#46: the agency zone that holds its customers' Cloudflare-for-SaaS custom hostnames — a zone NAME
  // such as "example.com" (the cell's Cell.cfZone). The custom-hostname-upsert / -get / -delete ops act
  // on THIS zone only: a signed job names a hostname, never a zone. Unset => those ops return a clean
  // ok:false and call nothing. Not a secret, but set it with `wrangler secret put` anyway: `wrangler
  // deploy` (and so every Workers Builds redeploy after a fork sync) removes plain variables that are
  // not in wrangler.toml, and wrangler.toml is the same file for every agency.
  CF_CUSTOM_HOSTNAME_ZONE?: string;

  // ── Direction-B cell-agent access (secrets) ───────────────────────────────
  // The agency's OWN on-VM cell-agent — the base URL of the cell-agent this
  // agency runs (e.g. "https://cell-syd.doubleyoup.com") and its bearer token.
  // Used ONLY by the Direction-B cell actuators (src/actuate.ts): `wp-cli` POSTs a
  // shell-quoted `wp <args>` command and `db-export` POSTs a DB-export-and-upload
  // script, both to `${CELL_AGENT_URL}/exec` with `Authorization: Bearer
  // ${CELL_AGENT_TOKEN}` — the agency's own cell credential, never a platform
  // credential. If EITHER is missing the actuator returns a clean ok:false and
  // makes no call. Set only as Worker secrets, never in wrangler.toml [vars].
  //
  // v1 LIMITATION: single-cell (one agency cell). A multi-cell agency needs
  // per-cell resolution (a cell selector + a map of URL/token pairs) before
  // these ops can target more than one cell.
  //
  // agency-orchestrator#22: `provision-ssh-keys` does NOT use this pair. Its signed job names the
  // gateway cell-agent of the site's own cell (gatewayAgentUrl + gatewayAgentToken), and a job
  // without that pair is refused, never sent here: this is the web node, which serves no SSH login.
  CELL_AGENT_URL?: string;
  CELL_AGENT_TOKEN?: string;
  // hub#43: the agency's FILE-NODE cell-agent (where /set-r2-target runs). The r2-site-key-install op posts
  // the new per-site media key straight to it, so no answer to the platform carries the key. The web-node CELL_AGENT_*
  // above cannot be used: only the file node can write /platform/<slug>/wp-config-real.php.
  // OPTIONAL, and no agency needs to set them: the signed install job names the site's own file-node agent and
  // its token (fileAgentUrl + fileAgentToken), and the job's pair wins. These two are only the fallback for a job
  // without that pair (from a platform older than those params). Use both or neither.
  CELL_FILE_AGENT_URL?: string;
  CELL_FILE_AGENT_TOKEN?: string;
  // agency-orchestrator#129 (planning/64 §6.2, §9): the agency's GATEWAY cell-agent, which runs the agent-cli
  // watcher. agent-cli-event-key-install posts the per-cell event key to `${CELL_GATEWAY_AGENT_URL}/agent-cli-event-key-install`
  // and agent-cli-remove posts to `/agent-cli-remove`, with `Authorization: Bearer ${CELL_GATEWAY_AGENT_TOKEN}`.
  // The app's signed jobs of these two ops name no gateway, so this pair is the only target; there is NO fallback to
  // CELL_AGENT_URL (the web node runs no watcher). Unset => both ops answer ok:false and send nothing. Use both or
  // neither, set only as Worker secrets. Same v1 single-cell limit as CELL_AGENT_URL above.
  CELL_GATEWAY_AGENT_URL?: string;
  CELL_GATEWAY_AGENT_TOKEN?: string;
  // app#236 Zero Wire: the credentials of `software-inventory-get` (src/actuate-software-inventory.ts), for
  // EVERY cell and node of the agency, as one JSON secret:
  //   { "agents": { "<agent host>": "<bearer>" },
  //     "relayTargets": { "<relay agent host>": { "<target private IPv4>": "<target bearer>" } } }
  // `agents` holds the bearer of each cell agent the op may read directly or use as a relay; `relayTargets`
  // holds, under the relay of a cell, the bearer of each private node behind it (the data node's
  // DY_METRICS_TOKEN). The signed job names the agent host and the target address; a host or address that
  // is not here is refused before any request. There is NO fallback to CELL_AGENT_URL / CELL_AGENT_TOKEN.
  // agency-orchestrator#182: each value is a token the node already has (its CELL_AGENT_TOKEN, or the data
  // node's DY_METRICS_TOKEN), which the orchestrator derives per cell; the Worker derives nothing here.
  // Unset => the op answers ok:false (not-configured) and sends nothing. Set only as a Worker secret.
  SOFTWARE_INVENTORY_CREDENTIALS?: string;
  /** hub#43 L7: the Cloudflare account id R2_PROVISION_API_TOKEN must belong to. When set, the media ops refuse any other account. */
  R2_EXPECTED_ACCOUNT_ID?: string;

  // hub#222 (media soft delete): the root of every site's media credential. A site's credential is
  // hex(HMAC-SHA256(MEDIA_SITE_SECRET, <its bucket>)); media-site-credential-install writes it into the site's
  // wp-config as DOUBLEYOUP_MEDIA_SITE_TOKEN, and the site-facing routes POST /media/* check it. At least 32
  // characters (for example `openssl rand -hex 32`); shorter or unset => /media/* answers 503 and the install
  // refuses. Changing it invalidates EVERY site's credential until media-site-credential-install runs again for
  // each site. Never in wrangler.toml [vars]. The /media/* routes also sign R2 requests with R2_PROVISION_API_TOKEN
  // (its S3 form: token id + sha256 of the value), so that token must be set too.
  MEDIA_SITE_SECRET?: string;

  // planning/49 Phase 3 (I4): THIS Worker's own script name, as Cloudflare knows it (the name in the
  // dashboard, e.g. "example-agency"). edge-gate-deploy binds the session gate's DY_MINTER service binding to it,
  // so the gate can call this Worker's SessionGateMinter entrypoint. It cannot come from wrangler.toml: a
  // fork deployed by Workers Builds runs under the name of the Worker it is connected to, not the `name`
  // in its wrangler.toml (I0: an agency's Worker can be named "example-agency" in the dashboard while its fork's wrangler.toml says "agencydoubleyoup"). Unset =>
  // edge-gate-deploy refuses and says what to set. Not a secret, but set it with `wrangler secret put
  // DY_WORKER_NAME` for the CF_CUSTOM_HOSTNAME_ZONE reason: a redeploy removes plain variables that are not
  // in wrangler.toml.
  DY_WORKER_NAME?: string;

  // ── hub#476 / planning/58: self-hosted servers ────────────────────────────
  // The root of every host-agent token. A cell's token is HKDF-SHA256(HOST_AGENT_MASTER_KEY, cellId)
  // (actuate-host.ts::deriveHostAgentToken); only this Worker can derive it. At least 32 characters
  // (openssl rand -hex 32). Rotating it invalidates every host-agent token of this Worker: each server
  // needs host-repair (or the manual enrol again) to take the new one.
  HOST_AGENT_MASTER_KEY?: string;
  // The installer pin (planning/58 §6.2), set by the AGENCY, never by a job: the one https origin that
  // serves /self-hosted/host-install-<sha256>.sh, and 1-4 accepted installer sha256 values, comma-separated.
  // host-bootstrap / host-repair / GET /enroll-host refuse any other installer. Not secrets, but set them with
  // `wrangler secret put` for the CF_CUSTOM_HOSTNAME_ZONE reason (a redeploy removes plain variables).
  HOST_INSTALLER_ORIGIN?: string;
  HOST_INSTALLER_SHA256S?: string;
  // The one-time enrol code of the manual path (POST /enroll-host, planning/58 §7.4). At least 32 characters;
  // a new value for each enrolment. A used value is refused.
  HOST_ENROLL_CODE?: string;
  // Per server N (1-99), read by name (actuate-host.ts), so they are not listed as fields:
  //   SELF_HOSTED_<N>_SSH_KEY   secret: the server's unencrypted OpenSSH ed25519 private key. Used ONLY by
  //                             host-ssh-check, host-bootstrap and host-repair. Never logged or returned.
  //   SELF_HOSTED_<N>_HOST_KEY  the server's ED25519 host-key fingerprint, SHA256:<43 chars>. The Worker
  //                             refuses a job naming another fingerprint and a server presenting another key.

  // AI provider keys.
  ANTHROPIC_API_KEY?: string;
  OPENROUTER_API_KEY?: string;
  // OpenAI — also authenticates Codex (same key, same account).
  OPENAI_API_KEY?: string;
}
