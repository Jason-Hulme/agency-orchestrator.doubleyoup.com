# Media soft delete (hub#222) — live proof steps

`npm run proof:media` proves, against ONE scratch R2 bucket, the R2
behaviours the Worker's media soft delete depends on. It runs the Worker's own
code (`src/media-store.ts`, `src/actuate-media.ts`, `src/sigv4.ts`) in Node with
the agency's `R2_PROVISION_API_TOKEN`. It does not need a deployed Worker.

| Step | Proves |
| --- | --- |
| a1, a2 | A presigned PUT that signs `if-none-match: *` creates a new key (200), and the same PUT onto that existing key answers **412** |
| b | The trash move (CopyObject with `x-amz-metadata-directive: COPY`) keeps the content type |
| b2 | A Worker copy onto an existing key is refused (**412**): R2 honours `cf-copy-destination-if-none-match: *` (an R2 beta extension). Rename, restore and the trash move rely on it to never replace an object |
| c1, c2 | `media-bucket-protect` writes the `trash/` lifecycle rule and bucket lock; a second run writes nothing |
| c3, c4 | A DELETE of the `trash/` object is refused (**409** expected) and the object is still there |
| d | With `--check-bucket <name>`: each named bucket exists in the token's account |

The script never prints the token, the derived S3 secret or a presigned URL.
Exit code 0 means every check passed.

## Warning: the scratch bucket stays locked for 30 days

Step c leaves a `trash/` object under a 30-day bucket lock. Until it expires,
the scratch bucket cannot be emptied or deleted. Use a bucket made only for
this proof, never a site's media bucket.

## Prereqs

- Node 22.18 or newer (the script loads the TypeScript sources directly), and
  `npm ci` in this repo.
- The agency's `R2_PROVISION_API_TOKEN`: an account-owned token with Workers R2
  Storage: Edit. Read it from wherever the agency keeps it; do not paste it
  into a file in the repo.
- A scratch bucket named `doubleyoup-media-<something>` in the same account,
  for example `doubleyoup-media-proof222`. Create it in the dashboard (R2 →
  Create bucket) or with the existing `provision-r2` op.

## Run

```sh
read -rs R2_PROVISION_API_TOKEN && export R2_PROVISION_API_TOKEN
npm run proof:media -- doubleyoup-media-proof222
```

Optional: set `R2_EXPECTED_ACCOUNT_ID` to make the script refuse a token of
another account.

## The account check (planning/51, planning/52 D8)

hub#222 needs the media buckets of a cell to live in the same Cloudflare
account as the agency Worker that writes them. To check this for a cell, use
that agency Worker's `R2_PROVISION_API_TOKEN` and name the cell's media buckets:

```sh
npm run proof:media -- doubleyoup-media-proof222 \
  --check-bucket doubleyoup-media-<site prefix> \
  --check-bucket doubleyoup-media-<another site prefix>
```

A `[PASS] d` line means the bucket is in the token's account. A `[FAIL] d`
line (HTTP 404 or 403) means it is not, or the token cannot see it. In that case
the Worker cannot be the writer of that bucket, and the site must not switch to
Worker mode until its media moves (planning/52 relocate) into the agency's
account.

## Expected output

```text
account <account id>, bucket doubleyoup-media-proof222
[PASS] a1 presigned create-once PUT of a new key: HTTP 200 (want 200)
[PASS] a2 the same PUT onto the existing key: HTTP 412 (want 412)
[PASS] b  copy into trash/ keeps the content type: source "text/plain; charset=utf-8", trash "text/plain; charset=utf-8" (trash/<day>/proof222/proof-222/<run>.txt)
[PASS] b2 create-once CopyObject onto an existing key: HTTP 412 (want 412)
[PASS] c1 media-bucket-protect: lifecycle created, lock created
[PASS] c2 media-bucket-protect again writes nothing: lifecycle unchanged, lock unchanged
[PASS] c3 DELETE of the trash/ object: HTTP 409 ... (want 409)
[PASS] c4 the trash/ object is still there: present
```

A second run against the same bucket reports `lifecycle unchanged, lock
unchanged` in c1. If c3 answers a refusal status other than 409 (for example
403), the lock still works, but record the status: the docs name 409. The
Worker itself never deletes anything under `trash/`.

## Backup read credential (agency-orchestrator#67)

`npm run proof:media-backup-read` proves, against ONE scratch R2 bucket, that a
`media-backup-read-credential` credential can only read, and only inside its
prefixes. Like `proof:media`, it runs the Worker's own actuator in Node with the
agency's `R2_PROVISION_API_TOKEN`. Use a scratch bucket that never ran
`media-bucket-protect` (step c of `proof:media` locks `trash/`), for example
`doubleyoup-media-proof67`.

With the admin token, the script writes three small objects: one under
`<prefix>/proof-67/`, one under `trash/proof-67/` and one under
`proof-67-outside/`. After that it uses only the temporary credential:

| Step | Proves |
| --- | --- |
| m1 | The actuator mints a credential for `<prefix>/` and `trash/` with `permission: object-read-only` |
| r1-r4 | A GET of the live and the trash object, and a list of each prefix, succeed (200) |
| w1-w4 | A PUT (new key and overwrite) and a DELETE (live and trash) are refused (403) |
| w5 | The live object is unchanged |
| o1-o3 | A GET and a list outside the prefixes, and a list of the bucket root, are refused (403) |
| p1-p3 | A credential for `<prefix>/` only can not read the trash object, but can read the live one |

At the end the script deletes its objects with the admin token. It never prints
a token, the temporary credential or a signature. Exit code 0 means every check
passed.

```sh
read -rs R2_PROVISION_API_TOKEN && export R2_PROVISION_API_TOKEN
npm run proof:media-backup-read -- doubleyoup-media-proof67
```

## Restore write credential (agency-orchestrator#242)

`npm run proof:media-restore-write-credential` proves, against ONE scratch R2
bucket, what a `media-restore-write-credential` restore token can and cannot
do. It runs the Worker's own op and `/media/*` handler in Node with the
agency's `R2_PROVISION_API_TOKEN`. `MEDIA_SITE_SECRET` is a random value made
for the run, and the per-bucket counter and key lease use an in-memory
stand-in for the Durable Object. Use a scratch bucket that never ran
`media-bucket-protect`, for example `doubleyoup-media-proof242`.

| Step | Proves |
| --- | --- |
| m1-m2 | The op issues an `add` and a `replace` token for the bucket |
| m3 | A bucket that is not in the account is refused (`bucket-not-in-account`) |
| a1-a2 | An add token gets a create-once PUT: R2 takes it for a new key and answers 412 for an existing key |
| a3-a4 | An add token is refused (403) on `/media/replace`, `/media/delete`, `/media/rename` and `/media/list`; the existing object is unchanged |
| x1-x4 | A token of another bucket, an expired token and an add token edited to replace mode are refused (401); nothing changed |
| r1-r3 | A replace token moves the existing object to `trash/`, then its PUT writes the new bytes |
| r4 | A replace token is refused (403) on `/media/delete`, `/media/rename` and `/media/list` |

At the end the script deletes its objects with the admin token. It never prints
a token or a presigned URL. Exit code 0 means every check passed.

```sh
read -rs R2_PROVISION_API_TOKEN && export R2_PROVISION_API_TOKEN
npm run proof:media-restore-write-credential -- doubleyoup-media-proof242
```

## Backup Drive capability model (agency-orchestrator#274, doubleyoup#1520)

`npm run proof:media-backup-drive-capability` proves, against disposable files
in ONE explicitly named backup destination, the Google Drive facts that the
create-only upload and guarded delete ops (`media-backup-drive-read-token`,
`media-backup-upload-session` and `media-backup-delete`) depend on. Run it for
each new backup Shared Drive after the two roles are set, as the generic
permission check of that destination.

The script is standalone: Node 22 or newer, no `npm ci`, no Worker. It mints
its own tokens with the same JWT-bearer grant as the Worker. It needs two
DIFFERENT service accounts, given as the key JSON contents in the environment:

| Variable | Identity | Role on the backup Shared Drive |
| --- | --- | --- |
| `MEDIA_BACKUP_DRIVE_WRITER_KEY` | writer | **Contributor** |
| `MEDIA_BACKUP_DRIVE_DELETER_KEY` | deleter | **Manager** |

| Step | Proves |
| --- | --- |
| k1, k2 | The deleter may permanently delete (`canDeleteChildren`); the writer may add but not trash or delete |
| k3 | The writer creates the disposable folder `dy-proof-274-<run>` in the destination; every later write goes there |
| u1 | The writer starts a resumable session for one NEW file (the URL is never printed) |
| u2, u3, u5 | Chunk PUTs and a status query work with NO `Authorization` header |
| u4, u8 | An unfinished session has created no file |
| u6, u7 | The bytes match; a status query after completion returns the same file |
| o0 | (INFO) A control: two reads with no session call between them show whether `version` moves on its own |
| o1 | The completed session cannot change the file: after a second full PUT, a tail PUT, a longer PUT and a PATCH, the md5, size, name, marks and `headRevisionId` are unchanged. `version` is printed for information only: Drive documents that it also moves for server-side changes |
| t1 | Which timestamp is the completion: the script waits `--gap-seconds` (default 30) between session start and the last chunk, then compares `createdTime` and `modifiedTime` with Google's own `Date` headers. PASS means `createdTime` is the completion time |
| m1, m2 | The deleter reads the appProperties of the new file and of each `--existing-file` (an existing backup part or manifest; read-only GET) |
| r1-r6 | A `drive.readonly` token reads metadata and bytes, and is refused (403) on DELETE, PATCH, a new upload session and a content upload |
| c1-c3 | The writer's DELETE and trash are refused; the file is unchanged. c4 (INFO) records that the writer can still edit marks in place: that is why the writer key never leaves the Worker |
| d1-d3 | The deleter's DELETE answers 204, a GET afterwards answers 404. d3 (INFO) records the status of a second DELETE |
| d4 | The deleter removes the empty proof folder |

Safety: the script deletes only ids it created in this run, after it re-reads
that their one parent is its proof folder. The folder goes last, only when a
listing that includes trashed children shows it empty. An `--existing-file` is
only read. A real backup is never written, moved or deleted. It never prints a
key, a token or an upload URL.

```sh
export MEDIA_BACKUP_DRIVE_WRITER_KEY="$(cat /path/to/writer-key.json)"
export MEDIA_BACKUP_DRIVE_DELETER_KEY="$(cat /path/to/deleter-key.json)"
npm run proof:media-backup-drive-capability -- --shared-drive <shared drive id> \
  [--folder <folder id>] --existing-file <id of an existing backup part> \
  --existing-file <id of an existing backup manifest>
```

Exit code 0 means every judged check passed. A FAIL in u2, u3, u5, o1 or t1
means the capability model does not hold for that destination: do not point
the new ops at it.

### Result of 2026-12-30 (agency-orchestrator b0bf004)

Jason ran the first version on a backup Shared Drive with two new service
accounts (writer Contributor, deleter Manager). 28 of 29 checks passed:

- u2, u3, u5: chunk PUTs and status queries work with no `Authorization`.
  u4, u8: an unfinished session has no file.
- t1: `createdTime` is the completion time (+33.1 s after a session start
  that was 34.0 s before the last chunk), not the session start. The delete
  op measures retention from the witness manifest's `createdTime`.
- m1, m2: the deleter reads the marks of a new file and of an existing part
  and manifest.
- r3-r6: `drive.readonly` is refused (403 `insufficientPermissions`) on
  DELETE, PATCH, a new upload and a content upload.
- c1: the Contributor's DELETE answers `404 notFound`, not 403. c2: its trash
  answers 403. c4 (INFO): it can still edit marks in place.
- o1 failed only on `version` (1 -> 2). The md5, the name and the marks were
  unchanged after the four overwrite attempts, which sent other random bytes.
  That version of o1 did not print `headRevisionId`. o1 now judges on the md5,
  size, name, marks and head revision, and o0 is the control for `version`.
