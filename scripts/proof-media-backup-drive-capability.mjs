#!/usr/bin/env node
// agency-orchestrator#274 (doubleyoup#1520) — LIVE PROOF of the Drive capability model, against DISPOSABLE files only.
// See PROOF-MEDIA.md, "Backup Drive capability model".
//
//   npm run proof:media-backup-drive-capability -- --shared-drive <id> [--folder <id>] [--existing-file <id>]...
//                                                  [--gap-seconds <n>]
//
// Environment (the CONTENTS of two downloaded service-account key files, never a path in argv):
//   MEDIA_BACKUP_DRIVE_WRITER_KEY    the writer: Contributor on the backup Shared Drive.
//   MEDIA_BACKUP_DRIVE_DELETER_KEY   the deleter: Manager on the same Shared Drive. A different service account.
//
// It is standalone (Node 22 or newer, no npm install): it mints its own tokens with node:crypto, so it can run from a
// single copied file. It proves the facts the guarded Worker ops depend on:
//   (k) the writer and the deleter see the Shared Drive, with the expected capabilities;
//   (u) the writer starts a NEW-file resumable session; chunks and status queries then work with NO Authorization;
//       an unfinished session creates no file;
//   (o) a completed session cannot overwrite the file: bytes, size, name, marks and head revision stay the same
//       (o0 is a control that shows whether `version` moves with no session call at all);
//   (t) which Google timestamp (createdTime or modifiedTime) reflects the upload COMPLETION, not the session start;
//   (m) the deleter reads the appProperties of the new file and of each --existing-file (read-only GETs);
//   (r) a drive.readonly token reads, and is refused on DELETE, PATCH and both upload kinds;
//   (c) the writer cannot delete or trash;
//   (d) the deleter permanently deletes, and a GET afterwards answers 404.
//
// Safety: every write goes into ONE new folder `dy-proof-274-<run>` that this run creates in the given destination.
// The script deletes only file ids it created in this run, and only after it re-reads that their parent is that
// folder. An --existing-file is only read (GET metadata), never written. It never prints a key, a token or an upload
// URL (the session URL is a capability).

import { createSign, randomBytes, createHash } from "node:crypto";

const DRIVE_API = "https://www.googleapis.com/drive/v3";
const DRIVE_UPLOAD_API = "https://www.googleapis.com/upload/drive/v3";
const SCOPE_DRIVE = "https://www.googleapis.com/auth/drive";
const SCOPE_DRIVE_READONLY = "https://www.googleapis.com/auth/drive.readonly";
const CHUNK_BYTES = 256 * 1024;
const FILE_FIELDS =
  "id,name,mimeType,size,md5Checksum,version,headRevisionId,createdTime,modifiedTime,appProperties,parents,driveId,trashed";
const DRIVE_FOLDER_MIME_TYPE = "application/vnd.google-apps.folder";

const results = [];

function record(step, passed, detail) {
  results.push({ step, passed, detail });
  let mark = "FAIL";
  if (passed === true) {
    mark = "PASS";
  }
  if (passed === null) {
    mark = "INFO";
  }
  console.log(`[${mark}] ${step}: ${detail}`);
}

function usage(message) {
  if (message) {
    console.error(`error: ${message}`);
  }
  console.error(
    "usage: npm run proof:media-backup-drive-capability -- --shared-drive <id> [--folder <id>] [--existing-file <id>]... [--gap-seconds <n>]",
  );
  console.error("environment: MEDIA_BACKUP_DRIVE_WRITER_KEY (writer, Contributor), MEDIA_BACKUP_DRIVE_DELETER_KEY (deleter, Manager)");
  process.exit(2);
}

const DRIVE_ID_PATTERN = /^[A-Za-z0-9_-]{10,100}$/;

function parseArguments(argv) {
  const options = { sharedDriveId: null, folderId: null, existingFileIds: [], gapSeconds: 30 };
  for (let index = 0; index < argv.length; index += 1) {
    const name = argv[index];
    const value = argv[index + 1];
    if (value === undefined) {
      usage(`${name} needs a value`);
    }
    index += 1;
    if (name === "--shared-drive") {
      options.sharedDriveId = value;
    } else if (name === "--folder") {
      options.folderId = value;
    } else if (name === "--existing-file") {
      options.existingFileIds.push(value);
    } else if (name === "--gap-seconds") {
      options.gapSeconds = Number(value);
    } else {
      usage(`unknown option ${name}`);
    }
  }
  if (options.sharedDriveId === null) {
    usage("--shared-drive is required: name the backup destination explicitly");
  }
  const ids = [options.sharedDriveId, ...options.existingFileIds];
  if (options.folderId !== null) {
    ids.push(options.folderId);
  }
  for (const id of ids) {
    if (!DRIVE_ID_PATTERN.test(id)) {
      usage(`${JSON.stringify(id)} is not a Drive id`);
    }
  }
  if (!Number.isInteger(options.gapSeconds) || options.gapSeconds < 5 || options.gapSeconds > 600) {
    usage("--gap-seconds must be a whole number from 5 to 600");
  }
  return options;
}

function readKey(variableName) {
  const raw = process.env[variableName];
  if (!raw) {
    usage(`${variableName} is not set`);
  }
  let key = null;
  try {
    key = JSON.parse(raw);
  } catch {
    key = null;
  }
  if (!key || typeof key !== "object" || !key.client_email || !key.private_key) {
    usage(`${variableName} is not a service-account key JSON (client_email and private_key are needed)`);
  }
  return { clientEmail: key.client_email, privateKeyPem: key.private_key, tokenUri: key.token_uri || "https://oauth2.googleapis.com/token" };
}

function base64Url(input) {
  return Buffer.from(input).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

/** The same JWT-bearer grant as the Worker's mintGoogleAccessToken (src/validators.ts). Never prints the answer. */
async function mintToken(key, scope) {
  const nowSeconds = Math.floor(Date.now() / 1000);
  const header = base64Url(JSON.stringify({ alg: "RS256", typ: "JWT" }));
  const claims = base64Url(JSON.stringify({ iss: key.clientEmail, scope, aud: key.tokenUri, iat: nowSeconds, exp: nowSeconds + 3600 }));
  const signer = createSign("RSA-SHA256");
  signer.update(`${header}.${claims}`);
  const signature = signer.sign(key.privateKeyPem).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
  const form = new URLSearchParams();
  form.set("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer");
  form.set("assertion", `${header}.${claims}.${signature}`);
  const response = await fetch(key.tokenUri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString(),
  });
  if (!response.ok) {
    await response.body?.cancel().catch(() => {});
    throw new Error(`the token endpoint answered HTTP ${response.status} for ${key.clientEmail}`);
  }
  const data = await response.json();
  if (!data.access_token) {
    throw new Error(`the token endpoint gave no access token for ${key.clientEmail}`);
  }
  return data.access_token;
}

/**
 * One Drive request. `token` null sends NO Authorization header. Returns status, parsed JSON (when any), the Location
 * and Range headers and Google's Date header. The caller must never print `location`: it is an upload capability.
 */
async function drive(token, method, url, options = {}) {
  const headers = { ...(options.headers ?? {}) };
  if (token !== null) {
    headers.authorization = `Bearer ${token}`;
  }
  const response = await fetch(url, { method, headers, body: options.body, redirect: "manual" });
  const text = await response.text().catch(() => "");
  let body = null;
  if (text.length > 0) {
    try {
      body = JSON.parse(text);
    } catch {
      body = null;
    }
  }
  return {
    status: response.status,
    body,
    location: response.headers.get("location"),
    range: response.headers.get("range"),
    serverDateMs: Date.parse(response.headers.get("date") ?? ""),
  };
}

function reasonOf(answer) {
  const errors = answer.body?.error?.errors;
  if (Array.isArray(errors) && errors.length > 0 && typeof errors[0].reason === "string") {
    return ` ${errors[0].reason}`;
  }
  return "";
}

function describe(answer) {
  return `HTTP ${answer.status}${reasonOf(answer)}`;
}

function refused(answer) {
  return answer.status === 401 || answer.status === 403;
}

function fileUrl(fileId, query = "") {
  return `${DRIVE_API}/files/${encodeURIComponent(fileId)}?supportsAllDrives=true&fields=${FILE_FIELDS}${query}`;
}

async function getFile(token, fileId) {
  return await drive(token, "GET", fileUrl(fileId));
}

function md5Hex(bytes) {
  return createHash("md5").update(bytes).digest("hex");
}

function sleep(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function secondsBetween(laterMs, earlierMs) {
  return ((laterMs - earlierMs) / 1000).toFixed(1);
}

/** Start a resumable session for ONE new file with the writer token. Returns the session URL (a secret) or null. */
async function startSession(writerToken, parentId, name, appProperties, totalBytes) {
  const url = `${DRIVE_UPLOAD_API}/files?uploadType=resumable&supportsAllDrives=true&fields=${FILE_FIELDS}`;
  const answer = await drive(writerToken, "POST", url, {
    headers: {
      "content-type": "application/json; charset=UTF-8",
      "x-upload-content-type": "application/octet-stream",
      "x-upload-content-length": String(totalBytes),
    },
    body: JSON.stringify({ name, parents: [parentId], appProperties }),
  });
  return answer;
}

/** A chunk PUT to the session with NO Authorization header. */
async function putChunk(sessionUrl, bytes, start, total) {
  const last = start + bytes.byteLength - 1;
  return await drive(null, "PUT", sessionUrl, {
    headers: { "content-length": String(bytes.byteLength), "content-range": `bytes ${start}-${last}/${total}` },
    body: bytes,
  });
}

/** A status query to the session with NO Authorization header. */
async function sessionStatus(sessionUrl, total) {
  return await drive(null, "PUT", sessionUrl, { headers: { "content-length": "0", "content-range": `bytes */${total}` } });
}

/** Folder listing with the given token, trashed children included (no `trashed` clause). */
async function listChildren(token, sharedDriveId, folderId) {
  const query = new URLSearchParams({
    q: `'${folderId}' in parents`,
    corpora: "drive",
    driveId: sharedDriveId,
    includeItemsFromAllDrives: "true",
    supportsAllDrives: "true",
    pageSize: "100",
    fields: "files(id,name,trashed)",
  });
  return await drive(token, "GET", `${DRIVE_API}/files?${query.toString()}`);
}

async function capabilitiesOf(token, sharedDriveId, folderId) {
  if (folderId === null) {
    const answer = await drive(token, "GET", `${DRIVE_API}/drives/${encodeURIComponent(sharedDriveId)}?fields=id,capabilities`);
    return { answer, capabilities: answer.body?.capabilities ?? null };
  }
  const answer = await drive(
    token,
    "GET",
    `${DRIVE_API}/files/${encodeURIComponent(folderId)}?supportsAllDrives=true&fields=id,driveId,capabilities`,
  );
  return { answer, capabilities: answer.body?.capabilities ?? null };
}

function describeCapabilities(capabilities) {
  if (capabilities === null) {
    return "no capabilities";
  }
  const names = ["canAddChildren", "canTrashChildren", "canDeleteChildren"];
  return names.map((name) => `${name}=${capabilities[name]}`).join(", ");
}

async function main() {
  const options = parseArguments(process.argv.slice(2));
  const writerKey = readKey("MEDIA_BACKUP_DRIVE_WRITER_KEY");
  const deleterKey = readKey("MEDIA_BACKUP_DRIVE_DELETER_KEY");
  if (writerKey.clientEmail === deleterKey.clientEmail) {
    usage("the writer and the deleter must be two different service accounts");
  }
  const destinationParentId = options.folderId ?? options.sharedDriveId;
  console.log(`writer ${writerKey.clientEmail}, deleter ${deleterKey.clientEmail}`);
  console.log(`destination: Shared Drive ${options.sharedDriveId}${options.folderId === null ? "" : `, folder ${options.folderId}`}`);

  const writerToken = await mintToken(writerKey, SCOPE_DRIVE);
  const readToken = await mintToken(writerKey, SCOPE_DRIVE_READONLY);
  const deleterToken = await mintToken(deleterKey, SCOPE_DRIVE);
  record("k0 mint writer (drive), read (drive.readonly) and deleter (drive) tokens", true, "three tokens minted (not printed)");

  // (k) access and roles.
  const deleterAccess = await capabilitiesOf(deleterToken, options.sharedDriveId, options.folderId);
  const deleterCanDelete = deleterAccess.answer.status === 200 && deleterAccess.capabilities?.canDeleteChildren === true;
  record(
    "k1 the deleter sees the destination and may permanently delete in it (Manager)",
    deleterCanDelete,
    `${describe(deleterAccess.answer)}, ${describeCapabilities(deleterAccess.capabilities)} (want 200, canDeleteChildren=true)`,
  );
  const writerAccess = await capabilitiesOf(writerToken, options.sharedDriveId, options.folderId);
  const writerIsContributor =
    writerAccess.answer.status === 200 &&
    writerAccess.capabilities?.canAddChildren === true &&
    writerAccess.capabilities?.canDeleteChildren === false &&
    writerAccess.capabilities?.canTrashChildren === false;
  record(
    "k2 the writer may add but not trash or delete (Contributor)",
    writerIsContributor,
    `${describe(writerAccess.answer)}, ${describeCapabilities(writerAccess.capabilities)} (want canAddChildren=true, canTrashChildren=false, canDeleteChildren=false)`,
  );
  if (!deleterCanDelete || writerAccess.answer.status !== 200) {
    console.log("stop: without access for both identities, nothing is written.");
    return finish();
  }

  const runId = `${new Date().toISOString().replace(/[^0-9]/g, "").slice(0, 14)}-${randomBytes(3).toString("hex")}`;
  const proofFolderName = `dy-proof-274-${runId}`;
  const createFolder = await drive(writerToken, "POST", `${DRIVE_API}/files?supportsAllDrives=true&fields=${FILE_FIELDS}`, {
    headers: { "content-type": "application/json; charset=UTF-8" },
    body: JSON.stringify({
      name: proofFolderName,
      mimeType: DRIVE_FOLDER_MIME_TYPE,
      parents: [destinationParentId],
      appProperties: { dyProof: "agency-orchestrator-274" },
    }),
  });
  const proofFolderId = createFolder.body?.id ?? null;
  record("k3 the writer creates the disposable proof folder", createFolder.status === 200 && proofFolderId !== null, `${describe(createFolder)} (${proofFolderName})`);
  if (proofFolderId === null) {
    return finish();
  }
  const createdFileIds = [];

  try {
    await runChecks({ options, writerToken, readToken, deleterToken, proofFolderId, runId, createdFileIds });
  } finally {
    await tidy(deleterToken, options.sharedDriveId, proofFolderId, createdFileIds);
  }
  return finish();
}

async function runChecks(context) {
  const { options, writerToken, readToken, deleterToken, proofFolderId, runId, createdFileIds } = context;
  const sharedDriveId = options.sharedDriveId;

  // The marks of a real backup part, with proof values, plus the new dyRetentionDays mark.
  const appProperties = {
    dyMediaBackup: "part",
    dyRequestId: `proof-274-${runId}`,
    dySiteId: "proof-274",
    dyPartIndex: "1",
    dyRetentionDays: "3",
  };
  const content = randomBytes(2 * CHUNK_BYTES + 1000);
  const firstChunk = content.subarray(0, CHUNK_BYTES);
  const restChunk = content.subarray(CHUNK_BYTES);
  const name = `dy-proof-274-${runId}-part-00001.zip`;

  // (u) a new-file session, used with no Authorization header.
  const start = await startSession(writerToken, proofFolderId, name, appProperties, content.byteLength);
  const sessionUrl = start.location;
  const sessionStartMs = start.serverDateMs;
  let sessionHost = "none";
  if (sessionUrl !== null) {
    sessionHost = new URL(sessionUrl).host;
  }
  record("u1 the writer starts a resumable session for a new file", start.status === 200 && sessionUrl !== null, `${describe(start)}, session host ${sessionHost} (URL not printed)`);
  if (sessionUrl === null) {
    return;
  }

  const chunkOne = await putChunk(sessionUrl, firstChunk, 0, content.byteLength);
  record("u2 first chunk with NO Authorization", chunkOne.status === 308, `${describe(chunkOne)}, range ${chunkOne.range} (want 308, bytes=0-${CHUNK_BYTES - 1})`);
  const statusMid = await sessionStatus(sessionUrl, content.byteLength);
  record("u3 status query with NO Authorization", statusMid.status === 308 && statusMid.range === `bytes=0-${CHUNK_BYTES - 1}`, `${describe(statusMid)}, range ${statusMid.range} (want 308, bytes=0-${CHUNK_BYTES - 1})`);

  const listedMid = await listChildren(deleterToken, sharedDriveId, proofFolderId);
  const visibleMid = (listedMid.body?.files ?? []).filter((file) => file.name === name);
  record("u4 an unfinished session has created no file (deleter listing)", listedMid.status === 200 && visibleMid.length === 0, `${describe(listedMid)}, ${visibleMid.length} file(s) named like the part (want 0)`);

  console.log(`waiting ${options.gapSeconds} s between the session start and the completion, so the timestamps can be told apart`);
  await sleep(options.gapSeconds * 1000);

  const final = await putChunk(sessionUrl, restChunk, CHUNK_BYTES, content.byteLength);
  const completedMs = final.serverDateMs;
  const uploaded = final.body;
  const finalOk = (final.status === 200 || final.status === 201) && typeof uploaded?.id === "string";
  record("u5 last chunk with NO Authorization completes the file", finalOk, `${describe(final)} (want 200 or 201 with the file)`);
  if (!finalOk) {
    return;
  }
  createdFileIds.push(uploaded.id);
  const expectedMd5 = md5Hex(content);
  record("u6 the stored bytes match", uploaded.md5Checksum === expectedMd5, `md5 ${uploaded.md5Checksum === expectedMd5 ? "matches" : "differs"}`);
  const statusAfter = await sessionStatus(sessionUrl, content.byteLength);
  record("u7 a status query after completion returns the same file", (statusAfter.status === 200 || statusAfter.status === 201) && statusAfter.body?.id === uploaded.id, `${describe(statusAfter)}`);

  // (o) the completed session cannot overwrite.
  // o0 is a CONTROL: two reads with no session call between them, a few seconds apart, show whether Drive moves
  // `version` on its own. Drive documents `version` as one that also changes for server-side changes a user cannot
  // see, and the 2026-12-30 run saw it go 1 -> 2 with every other field the same. So o1 judges on what an overwrite
  // would change (the bytes, the name, the marks and the head revision), and prints `version` as information only.
  const controlFirst = await getFile(deleterToken, uploaded.id);
  await sleep(5000);
  const before = await getFile(deleterToken, uploaded.id);
  record(
    "o0 control: two reads with no session call between them",
    null,
    `version ${controlFirst.body?.version} -> ${before.body?.version}, headRevisionId ${controlFirst.body?.headRevisionId === before.body?.headRevisionId ? "same" : "CHANGED"}, md5 ${controlFirst.body?.md5Checksum === before.body?.md5Checksum ? "same" : "CHANGED"}`,
  );
  const otherContent = randomBytes(content.byteLength);
  const overwriteWhole = await putChunk(sessionUrl, otherContent, 0, content.byteLength);
  const overwriteTail = await putChunk(sessionUrl, otherContent.subarray(CHUNK_BYTES), CHUNK_BYTES, content.byteLength);
  const longer = randomBytes(content.byteLength + CHUNK_BYTES);
  const overwriteLonger = await putChunk(sessionUrl, longer, 0, longer.byteLength);
  const metadataPatch = await drive(null, "PATCH", sessionUrl, {
    headers: { "content-type": "application/json; charset=UTF-8" },
    body: JSON.stringify({ name: "renamed-by-session", appProperties: { dyRequestId: "rewritten" } }),
  });
  const after = await getFile(deleterToken, uploaded.id);
  const sameHeadRevision =
    typeof before.body?.headRevisionId === "string" && after.body?.headRevisionId === before.body.headRevisionId;
  const unchanged =
    before.status === 200 &&
    after.status === 200 &&
    after.body.md5Checksum === expectedMd5 &&
    after.body.size === before.body.size &&
    sameHeadRevision &&
    after.body.name === name &&
    after.body.appProperties?.dyRequestId === appProperties.dyRequestId;
  record(
    "o1 the completed session cannot change the file (bytes, size, name, marks, head revision)",
    unchanged,
    `whole PUT ${describe(overwriteWhole)}, tail PUT ${describe(overwriteTail)}, longer PUT ${describe(overwriteLonger)}, ` +
      `PATCH ${describe(metadataPatch)}; md5 ${after.body?.md5Checksum === expectedMd5 ? "same" : "CHANGED"}, ` +
      `size ${after.body?.size === before.body?.size ? "same" : "CHANGED"}, ` +
      `headRevisionId ${sameHeadRevision ? "same" : `CHANGED or missing (${before.body?.headRevisionId ?? "none"} -> ${after.body?.headRevisionId ?? "none"})`}, ` +
      `name ${after.body?.name === name ? "same" : "CHANGED"}, marks ${after.body?.appProperties?.dyRequestId === appProperties.dyRequestId ? "same" : "CHANGED"}; ` +
      `version ${before.body?.version} -> ${after.body?.version} (information only, see o0)`,
  );

  // (t) the completion timestamp.
  const createdMs = Date.parse(after.body?.createdTime ?? "");
  const modifiedMs = Date.parse(after.body?.modifiedTime ?? "");
  // Google's Date header has whole seconds: allow 2 s either side.
  const toleranceMs = 2000;
  const createdIsCompletion = createdMs >= completedMs - toleranceMs;
  const modifiedIsCompletion = modifiedMs >= completedMs - toleranceMs;
  let rule = "neither";
  if (createdIsCompletion && modifiedIsCompletion) {
    rule = "createdTime and modifiedTime";
  } else if (createdIsCompletion) {
    rule = "createdTime only";
  } else if (modifiedIsCompletion) {
    rule = "modifiedTime only";
  }
  record(
    "t1 the timestamp that reflects completion (not the session start)",
    createdIsCompletion,
    `${rule}. Session start (Google Date) +0 s; completion +${secondsBetween(completedMs, sessionStartMs)} s; ` +
      `createdTime +${secondsBetween(createdMs, sessionStartMs)} s; modifiedTime +${secondsBetween(modifiedMs, sessionStartMs)} s ` +
      "(PASS means createdTime is the completion time; the Worker never sends createdTime, and the writer key stays in the Worker)",
  );

  // (m) the deleter reads the marks.
  const marksSeen = after.body?.appProperties ?? {};
  const allMarks = Object.entries(appProperties).every(([key, value]) => marksSeen[key] === value);
  record("m1 the deleter reads the appProperties of the new file", allMarks, `${Object.keys(marksSeen).length} mark(s) visible: ${Object.keys(marksSeen).sort().join(", ")}`);
  if (options.existingFileIds.length === 0) {
    record("m2 the deleter reads the appProperties of an existing backup", false, "not run: pass --existing-file <id> of an existing backup part or manifest (read-only GET)");
  }
  for (const existingId of options.existingFileIds) {
    const existing = await getFile(deleterToken, existingId);
    const marks = existing.body?.appProperties ?? {};
    const kind = marks.dyMediaBackup;
    const ok = existing.status === 200 && typeof kind === "string" && typeof marks.dyRequestId === "string" && typeof marks.dySiteId === "string";
    record(
      `m2 the deleter reads the appProperties of existing file ${existingId}`,
      ok,
      `${describe(existing)}, dyMediaBackup=${kind ?? "missing"}, marks: ${Object.keys(marks).sort().join(", ") || "none"}, createdTime ${existing.body?.createdTime ?? "?"}, trashed ${existing.body?.trashed}`,
    );
  }

  // (r) the read-only token.
  const readMeta = await getFile(readToken, uploaded.id);
  record("r1 drive.readonly reads the metadata", readMeta.status === 200, describe(readMeta));
  const readBytes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(uploaded.id)}?alt=media&supportsAllDrives=true`, {
    headers: { authorization: `Bearer ${readToken}` },
  });
  const downloaded = Buffer.from(await readBytes.arrayBuffer());
  record("r2 drive.readonly downloads the bytes", readBytes.status === 200 && md5Hex(downloaded) === expectedMd5, `HTTP ${readBytes.status}`);
  const readDelete = await drive(readToken, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(uploaded.id)}?supportsAllDrives=true`);
  record("r3 drive.readonly DELETE is refused", refused(readDelete), `${describe(readDelete)} (want 403)`);
  const readPatch = await drive(readToken, "PATCH", fileUrl(uploaded.id), {
    headers: { "content-type": "application/json; charset=UTF-8" },
    body: JSON.stringify({ trashed: true, appProperties: { dyRequestId: "rewritten" } }),
  });
  record("r4 drive.readonly PATCH (trash, marks) is refused", refused(readPatch), `${describe(readPatch)} (want 403)`);
  const readNewSession = await startSession(readToken, proofFolderId, `${name}.readonly-new`, {}, 10);
  record("r5 drive.readonly cannot start an upload of a new file", refused(readNewSession), `${describe(readNewSession)} (want 403)`);
  const readUpdate = await drive(readToken, "PATCH", `${DRIVE_UPLOAD_API}/files/${encodeURIComponent(uploaded.id)}?uploadType=media&supportsAllDrives=true`, {
    headers: { "content-type": "application/octet-stream" },
    body: otherContent,
  });
  record("r6 drive.readonly cannot upload new content over the file", refused(readUpdate), `${describe(readUpdate)} (want 403)`);
  if (readNewSession.location !== null) {
    console.log("note: drive.readonly got a session URL; it is not used and expires on its own");
  }

  // (c) the writer cannot delete or trash.
  const writerDelete = await drive(writerToken, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(uploaded.id)}?supportsAllDrives=true`);
  record("c1 the writer's DELETE is refused", writerDelete.status === 403 || writerDelete.status === 404, `${describe(writerDelete)} (want 403; a Content manager gets 404)`);
  const writerTrash = await drive(writerToken, "PATCH", fileUrl(uploaded.id), {
    headers: { "content-type": "application/json; charset=UTF-8" },
    body: JSON.stringify({ trashed: true }),
  });
  record("c2 the writer cannot trash", refused(writerTrash), `${describe(writerTrash)} (want 403)`);
  const stillThere = await getFile(deleterToken, uploaded.id);
  record("c3 the file is still there, not trashed, unchanged", stillThere.status === 200 && stillThere.body.trashed === false && stillThere.body.md5Checksum === expectedMd5, `${describe(stillThere)}, trashed ${stillThere.body?.trashed}`);
  // The writer can still edit metadata in place (Contributor). This is WHY the writer key must stay in the Worker.
  const writerMarks = await drive(writerToken, "PATCH", fileUrl(uploaded.id), {
    headers: { "content-type": "application/json; charset=UTF-8" },
    body: JSON.stringify({ appProperties: { dyProofEdited: "yes" } }),
  });
  record("c4 the writer token can edit marks in place (why it never leaves the Worker)", null, `${describe(writerMarks)}`);

  // (d) the deleter's permanent delete, and the 404 shape.
  const deleterDelete = await drive(deleterToken, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(uploaded.id)}?supportsAllDrives=true`);
  record("d1 the deleter's DELETE removes the file permanently", deleterDelete.status === 204, `${describe(deleterDelete)} (want 204)`);
  const goneCheck = await getFile(deleterToken, uploaded.id);
  record("d2 a GET by the deleter afterwards answers 404", goneCheck.status === 404, `${describe(goneCheck)} (want 404)`);
  if (deleterDelete.status === 204 && goneCheck.status === 404) {
    createdFileIds.splice(createdFileIds.indexOf(uploaded.id), 1);
  }
  const secondDelete = await drive(deleterToken, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(uploaded.id)}?supportsAllDrives=true`);
  record("d3 a second DELETE of the same id", null, `${describe(secondDelete)} (a 404 alone is not proof of absence: the Worker re-reads)`);

  // An unfinished session again, to show it stays without a file.
  const pendingName = `dy-proof-274-${runId}-unfinished.zip`;
  const pending = await startSession(writerToken, proofFolderId, pendingName, appProperties, 2 * CHUNK_BYTES);
  if (pending.location !== null) {
    await putChunk(pending.location, randomBytes(CHUNK_BYTES), 0, 2 * CHUNK_BYTES);
    const listedPending = await listChildren(deleterToken, sharedDriveId, proofFolderId);
    const pendingVisible = (listedPending.body?.files ?? []).filter((file) => file.name === pendingName);
    record("u8 a half-sent session has no file (expires unused after about a week)", listedPending.status === 200 && pendingVisible.length === 0, `${describe(listedPending)}, ${pendingVisible.length} file(s) (want 0)`);
  }
}

/**
 * Remove what this run created, with the deleter. Each id is re-read first: only a file whose one parent is the proof
 * folder is deleted. The folder goes last, and only when a listing (trashed children included) shows it empty.
 */
async function tidy(deleterToken, sharedDriveId, proofFolderId, createdFileIds) {
  for (const fileId of createdFileIds) {
    const current = await getFile(deleterToken, fileId);
    if (current.status !== 200 || current.body.parents?.length !== 1 || current.body.parents[0] !== proofFolderId) {
      console.log(`note: did not remove ${fileId} (${describe(current)}); check the proof folder by hand`);
      continue;
    }
    const removed = await drive(deleterToken, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(fileId)}?supportsAllDrives=true`);
    if (removed.status !== 204) {
      console.log(`note: could not remove ${fileId} (${describe(removed)})`);
    }
  }
  const listing = await listChildren(deleterToken, sharedDriveId, proofFolderId);
  const children = listing.body?.files ?? [];
  if (listing.status !== 200 || children.length > 0) {
    console.log(`note: the proof folder ${proofFolderId} is not empty or not listable (${describe(listing)}, ${children.length} item(s)); it stays`);
    return;
  }
  const removedFolder = await drive(deleterToken, "DELETE", `${DRIVE_API}/files/${encodeURIComponent(proofFolderId)}?supportsAllDrives=true`);
  record("d4 the deleter removes the empty proof folder", removedFolder.status === 204, `${describe(removedFolder)} (want 204)`);
}

function finish() {
  const judged = results.filter((entry) => entry.passed !== null);
  const failed = judged.filter((entry) => entry.passed === false);
  console.log(`\n${judged.length - failed.length}/${judged.length} checks passed.`);
  process.exit(failed.length === 0 ? 0 : 1);
}

await main();
