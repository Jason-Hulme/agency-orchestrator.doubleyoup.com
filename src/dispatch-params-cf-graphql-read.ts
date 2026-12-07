// agency-orchestrator#131 (doubleyoup#903) — params of the read-only `cf-graphql-read` op.
//
// The op runs ONE Cloudflare GraphQL Analytics query with the agency's own token. The query text comes from
// the signed job, so this module is the scope check: it parses the query into its syntax tree with the
// maintained `graphql` package (never a text match) and refuses it unless every dataset it reads is bound to
// the zones, accounts, hosts and time window that the signed job names. Every check runs here, in the param
// validator, so a refused query never reaches Cloudflare.
//
// WHY THE FILTER RULES ARE SOUND: a Cloudflare analytics filter is an AND of its keys. `AND: [...]` adds more
// AND terms, and `OR: [...]` adds one term that is true when any element is true. So a key at the top level of
// the filter, or at the top level of an object inside `AND` (recursively), holds for EVERY row the dataset
// returns, whatever the `OR` terms say. Only those "must" keys count as a scope bound. Keys inside `OR` can only
// narrow the result further, so they never satisfy a bound, but the host and path operator refusals still
// apply to them.
//
// The query the Worker sends is `print()` of the checked syntax tree, not the job's text. So Cloudflare runs
// exactly the tree that was checked: comments, odd whitespace and escapes cannot hide a part of the query.
//
// TWIN: the app signs these params for its MCP tools (doubleyoup#903). Keep the rules in step with the app copy.

import { Kind, parse, print } from "graphql";
import type {
  ArgumentNode,
  DocumentNode,
  FieldNode,
  OperationDefinitionNode,
  SelectionSetNode,
  ValueNode,
} from "graphql";
import type { ParamsVerdict } from "./dispatch-params.js";
import { isCustomHostnameFqdn } from "./dispatch-params-custom-hostname.js";

// ── Job profiles (Decision (genius), 2026-12-07, doubleyoup#903 D1) ──────────────────────────────────────
// The app sets `profile` from its code path, never from tool arguments:
// - `fixed`: a query that the app's own code builds (server-constant patterns). It may use free path patterns.
// - `open`: a query that a user wrote (query_cloudflare_analytics). A free `_like` pattern on the path is a count
//   oracle that reads a full path one character at a time (`/reset/a%`, `/reset/b%`, ...), so only two coarse
//   pattern forms pass, and the ceilings are lower.
// A job without `profile` is treated as `open`, the stricter one.
export type CfGraphqlReadProfile = "fixed" | "open";
const DEFAULT_PROFILE: CfGraphqlReadProfile = "open";

// ── Hard ceilings: a job may ask for less, never for more ─────────────────────────────────────────────────
/** The widest time window of one dataset filter (the epic caps reads at 24 hours). Same in both profiles. */
export const CF_GRAPHQL_MAX_WINDOW_SECONDS_CEILING = 24 * 60 * 60;
/** The longest run of one job, all requests included. Well below the orchestrator's 90 s dispatch timeout. */
export const CF_GRAPHQL_TIMEOUT_MS_CEILING = 30_000;

interface ProfileCeilings {
  /** The most rows one dataset may return. */
  maxRows: number;
  /** The most Cloudflare requests of one job: the query plus retries after a 429, a 5xx or a network error. */
  maxRequests: number;
  /** The largest Cloudflare response the Worker reads into memory. */
  maxResponseBytes: number;
}

/** `open` stays at half of `fixed` or lower (D1 step 8). */
export const CF_GRAPHQL_PROFILE_CEILINGS: Record<CfGraphqlReadProfile, ProfileCeilings> = {
  fixed: { maxRows: 10_000, maxRequests: 3, maxResponseBytes: 8 * 1024 * 1024 },
  open: { maxRows: 1_000, maxRequests: 1, maxResponseBytes: 1024 * 1024 },
};

// The two path pattern forms an `open` job may use with `_like` / `_notlike` on clientRequestPath:
// a first segment with an optional `/%` tail (`/wp-admin/%`, `/xmlrpc.php`), or a file extension (`%.php`).
const OPEN_PATH_PATTERNS = [/^\/[^/%_]*(\/%)?$/, /^%\.[a-z0-9]{1,5}$/];

// Input limits on the job itself, so a huge query cannot use the Worker's CPU in the parser.
const QUERY_MAX_LENGTH = 20_000;
const QUERY_MAX_TOKENS = 4_000;
const ZONE_TAGS_MAX = 50;
const ACCOUNT_TAGS_MAX = 10;
const HOSTS_MAX = 1_000;

const CLOUDFLARE_TAG_RE = /^[a-f0-9]{32}$/;
// Cloudflare GraphQL time values are RFC 3339 UTC strings. Only this plain form is accepted, so the Worker and
// Cloudflare read the same instant.
const DATETIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;

// ── Column allowlist per dataset (Decision (genius) D1 steps 1-3): deny by default ─────────────────────────
// One list per dataset serves the selection, the filter keys (after the operator suffix is cut off) and the
// `orderBy` values. Query-string, referer, cookie and header columns and `matches` / `metadata` are on no list,
// in either profile: the epic forbids reads of query strings and cookies, and a `_like` filter plus counts
// would leak them one character at a time. The names follow Cloudflare's Analytics GraphQL schema; a name that
// Cloudflare does not know only makes Cloudflare refuse the query.

const TIME_GROUP_COLUMNS = ["date", "datetimeMinute", "datetimeFiveMinutes", "datetimeFifteenMinutes", "datetimeHour"];

const HTTP_REQUEST_COLUMNS = [
  "datetime",
  "clientRequestHTTPHost",
  "clientRequestPath",
  "clientRequestHTTPMethodName",
  "clientRequestHTTPProtocol",
  "clientRequestScheme",
  "userAgent",
  "userAgentBrowser",
  "userAgentOS",
  "clientDeviceType",
  "clientIP",
  "clientAsn",
  "clientASNDescription",
  "clientCountryName",
  "clientSSLProtocol",
  "edgeResponseStatus",
  "originResponseStatus",
  "cacheStatus",
  "edgeResponseContentTypeName",
  "coloCode",
  "requestSource",
  "securityAction",
  "securitySource",
  "verifiedBotCategory",
  "botScore",
  "botScoreSrcName",
  "botManagementDecision",
];

const FIREWALL_EVENT_COLUMNS = [
  "datetime",
  "action",
  "source",
  "kind",
  "ruleId",
  "rulesetId",
  "description",
  "rayName",
  "sampleInterval",
  "clientRequestHTTPHost",
  "clientRequestPath",
  "clientRequestHTTPMethodName",
  "clientRequestHTTPProtocol",
  "clientRequestScheme",
  "userAgent",
  "clientIP",
  "clientIPClass",
  "clientAsn",
  "clientASNDescription",
  "clientCountryName",
  "edgeColoName",
  "edgeResponseStatus",
  "originResponseStatus",
];

interface DatasetColumns {
  /** The row columns: filter keys, and for a groups dataset the fields inside `dimensions`. */
  columns: ReadonlySet<string>;
  /** For a groups dataset: the metric blocks (`sum { ... }`, `avg { ... }`) and their fields. Null for rows. */
  metricBlocks: ReadonlyMap<string, ReadonlySet<string>> | null;
}

/**
 * The datasets a job may read. Each one filters its rows by the `datetime` field, which the window check uses.
 * `firewallEventsAdaptive` and `httpRequestsAdaptiveGroups` are the ones the app tools need
 * (get_firewall_events, get_ip_activity); the other two are their row / group twins.
 */
const DATASET_COLUMNS: ReadonlyMap<string, DatasetColumns> = new Map([
  ["firewallEventsAdaptive", { columns: new Set(FIREWALL_EVENT_COLUMNS), metricBlocks: null }],
  [
    "firewallEventsAdaptiveGroups",
    {
      columns: new Set([...FIREWALL_EVENT_COLUMNS, ...TIME_GROUP_COLUMNS]),
      metricBlocks: new Map([["avg", new Set(["sampleInterval"])]]),
    },
  ],
  [
    "httpRequestsAdaptive",
    {
      columns: new Set([...HTTP_REQUEST_COLUMNS, "rayName", "sampleInterval", "edgeResponseBytes", "edgeTimeToFirstByteMs", "originResponseDurationMs"]),
      metricBlocks: null,
    },
  ],
  [
    "httpRequestsAdaptiveGroups",
    {
      columns: new Set([...HTTP_REQUEST_COLUMNS, ...TIME_GROUP_COLUMNS]),
      metricBlocks: new Map([
        ["sum", new Set(["edgeResponseBytes", "visits", "edgeTimeToFirstByteMs", "originResponseDurationMs"])],
        ["avg", new Set(["sampleInterval", "edgeTimeToFirstByteMs", "originResponseDurationMs"])],
      ]),
    },
  ],
]);

// Only for a clearer refusal reason: these columns are on no list above, so they are refused in any case.
const NEVER_ALLOWED_COLUMN_RE = /query|referer|cookie|header|^matches$|^metadata$/i;

const DATASET_ARGUMENTS = new Set(["filter", "limit", "orderBy"]);
const WINDOW_FIELD = "datetime";
const HOST_FIELD = "clientRequestHTTPHost";
const PATH_FIELD = "clientRequestPath";
const USER_AGENT_FIELD = "userAgent";
const FILTER_OPERATORS = ["geq", "gt", "leq", "lt", "neq", "in", "notin", "like", "notlike", "has", "hasany", "hasall"];

/** One `viewer.zones` or `viewer.accounts` node of the query, so the Worker can see a tag that came back empty. */
export interface CfGraphqlScopeNode {
  kind: "zones" | "accounts";
  /** The key of the node in `data.viewer`: its alias, or its name. */
  responseKey: string;
  /** How many tags the node's filter names; Cloudflare returns one element for each tag the token can read. */
  expectedCount: number;
}

export interface CfGraphqlReadParams {
  /** The checked query, printed from its syntax tree. This is the text the Worker sends. */
  query: string;
  profile: CfGraphqlReadProfile;
  scopeNodes: CfGraphqlScopeNode[];
  zoneTags: string[];
  accountTags: string[];
  /** Set for a site-scoped job: every dataset filter must test the host against this list. */
  hosts: string[] | null;
  maxWindowSeconds: number;
  maxRowsPerDataset: number;
  maxRequests: number;
  maxResponseBytes: number;
  timeoutMs: number;
}

/** The parts of the job that the query checks need. */
interface QueryScope {
  profile: CfGraphqlReadProfile;
  /** Filled while the checks walk the query. */
  scopeNodes: CfGraphqlScopeNode[];
  zoneTags: Set<string>;
  accountTags: Set<string>;
  hosts: Set<string> | null;
  maxWindowMilliseconds: number;
  maxRowsPerDataset: number;
}

type Refusal = { ok: false; reason: string };
type Check = Refusal | null;

// The refusals this module made. A literal object in the query can look like `{ok: false, reason: ...}`, so
// isRefusal checks membership here, never the shape of a value.
const refusalsMade = new WeakSet<object>();

function refuse(reason: string): Refusal {
  const refusal: Refusal = { ok: false, reason: `cf-graphql-read: ${reason}` };
  refusalsMade.add(refusal);
  return refusal;
}

const PARAM_KEYS = new Set([
  "query",
  "profile",
  "zoneTags",
  "accountTags",
  "hosts",
  "maxWindowSeconds",
  "maxRowsPerDataset",
  "maxRequests",
  "maxResponseBytes",
  "timeoutMs",
]);

function readLimit(record: Record<string, unknown>, key: string, ceiling: number): number | Refusal {
  const value = record[key];
  if (typeof value !== "number" || !Number.isInteger(value) || value < 1) {
    return refuse(`${key} must be a positive integer`);
  }
  if (value > ceiling) {
    return refuse(`${key} must be at most ${ceiling}`);
  }
  return value;
}

function readTagList(record: Record<string, unknown>, key: string, maxCount: number, required: boolean): string[] | Refusal {
  const value = record[key];
  if (value === undefined && !required) {
    return [];
  }
  if (!Array.isArray(value) || value.length === 0 || value.length > maxCount) {
    return refuse(`${key} must be a list of 1-${maxCount} Cloudflare tags`);
  }
  const tags: string[] = [];
  for (const tag of value) {
    if (typeof tag !== "string" || !CLOUDFLARE_TAG_RE.test(tag)) {
      return refuse(`${key} must hold only 32-character lowercase hex tags`);
    }
    if (tags.includes(tag)) {
      return refuse(`${key} holds a duplicate tag`);
    }
    tags.push(tag);
  }
  return tags;
}

function readHosts(record: Record<string, unknown>): string[] | null | Refusal {
  const value = record.hosts;
  if (value === undefined) {
    return null;
  }
  if (!Array.isArray(value) || value.length === 0 || value.length > HOSTS_MAX) {
    return refuse(`hosts must be a list of 1-${HOSTS_MAX} host names (leave it out for a zone-wide job)`);
  }
  const hosts: string[] = [];
  for (const host of value) {
    if (!isCustomHostnameFqdn(host) || host !== host.toLowerCase()) {
      return refuse("hosts must hold only lowercase host names");
    }
    if (hosts.includes(host)) {
      return refuse("hosts holds a duplicate host");
    }
    hosts.push(host);
  }
  return hosts;
}

function isRefusal(value: unknown): value is Refusal {
  return typeof value === "object" && value !== null && refusalsMade.has(value);
}

export function validateCfGraphqlReadParams(raw: unknown): ParamsVerdict<CfGraphqlReadParams> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return refuse("params must be a JSON object");
  }
  const record = raw as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!PARAM_KEYS.has(key)) {
      return refuse(`unknown param "${key}"`);
    }
  }

  let profile: CfGraphqlReadProfile = DEFAULT_PROFILE;
  if (record.profile !== undefined) {
    if (record.profile !== "fixed" && record.profile !== "open") {
      return refuse('profile must be "fixed" or "open"');
    }
    profile = record.profile;
  }
  const ceilings = CF_GRAPHQL_PROFILE_CEILINGS[profile];

  const zoneTags = readTagList(record, "zoneTags", ZONE_TAGS_MAX, true);
  if (isRefusal(zoneTags)) {
    return zoneTags;
  }
  const accountTags = readTagList(record, "accountTags", ACCOUNT_TAGS_MAX, false);
  if (isRefusal(accountTags)) {
    return accountTags;
  }
  const hosts = readHosts(record);
  if (isRefusal(hosts)) {
    return hosts;
  }
  const maxWindowSeconds = readLimit(record, "maxWindowSeconds", CF_GRAPHQL_MAX_WINDOW_SECONDS_CEILING);
  if (isRefusal(maxWindowSeconds)) {
    return maxWindowSeconds;
  }
  const maxRowsPerDataset = readLimit(record, "maxRowsPerDataset", ceilings.maxRows);
  if (isRefusal(maxRowsPerDataset)) {
    return maxRowsPerDataset;
  }
  const maxRequests = readLimit(record, "maxRequests", ceilings.maxRequests);
  if (isRefusal(maxRequests)) {
    return maxRequests;
  }
  const maxResponseBytes = readLimit(record, "maxResponseBytes", ceilings.maxResponseBytes);
  if (isRefusal(maxResponseBytes)) {
    return maxResponseBytes;
  }
  const timeoutMs = readLimit(record, "timeoutMs", CF_GRAPHQL_TIMEOUT_MS_CEILING);
  if (isRefusal(timeoutMs)) {
    return timeoutMs;
  }

  const queryText = record.query;
  if (typeof queryText !== "string" || queryText.trim() === "" || queryText.length > QUERY_MAX_LENGTH) {
    return refuse(`query must be a GraphQL document of 1-${QUERY_MAX_LENGTH} characters`);
  }
  let document: DocumentNode;
  try {
    document = parse(queryText, { noLocation: true, maxTokens: QUERY_MAX_TOKENS });
  } catch {
    // The parser's message quotes the query; the reason stays a local text.
    return refuse("query is not valid GraphQL (or has too many tokens)");
  }

  const scope: QueryScope = {
    profile,
    scopeNodes: [],
    zoneTags: new Set(zoneTags),
    accountTags: new Set(accountTags),
    hosts: hosts === null ? null : new Set(hosts),
    maxWindowMilliseconds: maxWindowSeconds * 1000,
    maxRowsPerDataset,
  };
  const documentRefusal = checkDocument(document, scope);
  if (documentRefusal !== null) {
    return documentRefusal;
  }

  return {
    ok: true,
    params: {
      query: print(document),
      profile,
      scopeNodes: scope.scopeNodes,
      zoneTags,
      accountTags,
      hosts,
      maxWindowSeconds,
      maxRowsPerDataset,
      maxRequests,
      maxResponseBytes,
      timeoutMs,
    },
  };
}

// ── The syntax-tree checks ────────────────────────────────────────────────────────────────────────────────

function checkDocument(document: DocumentNode, scope: QueryScope): Check {
  const operations: OperationDefinitionNode[] = [];
  for (const definition of document.definitions) {
    if (definition.kind === Kind.FRAGMENT_DEFINITION) {
      // A fragment can carry a dataset or a filter away from the place the checks look at. The app's tools
      // need none, so the Worker refuses every fragment instead of resolving them.
      return refuse("fragments are not allowed");
    }
    if (definition.kind !== Kind.OPERATION_DEFINITION) {
      return refuse("the document may hold only one query operation");
    }
    operations.push(definition);
  }
  if (operations.length !== 1) {
    return refuse("the document must hold exactly one operation");
  }
  const operation = operations[0] as OperationDefinitionNode;
  if (operation.operation !== "query") {
    return refuse(`only a query is allowed, not a ${operation.operation}`);
  }
  if ((operation.variableDefinitions ?? []).length > 0) {
    // Every value must be a literal in the query, so the checks see the value that Cloudflare uses.
    return refuse("variables are not allowed; write every value into the query");
  }
  if ((operation.directives ?? []).length > 0) {
    return refuse("directives are not allowed");
  }

  const rootFields = fieldsOf(operation.selectionSet);
  if (isRefusal(rootFields)) {
    return rootFields;
  }
  if (rootFields.length === 0) {
    return refuse("the query reads nothing");
  }
  for (const rootField of rootFields) {
    const rootRefusal = checkRootField(rootField, scope);
    if (rootRefusal !== null) {
      return rootRefusal;
    }
  }
  return null;
}

/** The fields of one selection set. Fragments, directives and introspection fields are refused here. */
function fieldsOf(selectionSet: SelectionSetNode): FieldNode[] | Refusal {
  const fields: FieldNode[] = [];
  for (const selection of selectionSet.selections) {
    if (selection.kind !== Kind.FIELD) {
      return refuse("fragments are not allowed");
    }
    if (selection.name.value.startsWith("__")) {
      return refuse(`introspection is not allowed (${selection.name.value})`);
    }
    if ((selection.directives ?? []).length > 0) {
      return refuse("directives are not allowed");
    }
    fields.push(selection);
  }
  return fields;
}

function checkRootField(field: FieldNode, scope: QueryScope): Check {
  if (field.name.value !== "viewer") {
    return refuse(`the query may read only viewer, not ${field.name.value}`);
  }
  if ((field.arguments ?? []).length > 0 || field.selectionSet === undefined) {
    return refuse("viewer takes no arguments and needs a selection");
  }
  const viewerFields = fieldsOf(field.selectionSet);
  if (isRefusal(viewerFields)) {
    return viewerFields;
  }
  for (const viewerField of viewerFields) {
    const name = viewerField.name.value;
    let refusal: Check;
    if (name === "zones") {
      refusal = checkScopeNode(viewerField, "zones", "zoneTag", scope.zoneTags, "zone", scope);
    } else if (name === "accounts") {
      if (scope.accountTags.size === 0) {
        return refuse("this job does not allow an accounts read");
      }
      refusal = checkScopeNode(viewerField, "accounts", "accountTag", scope.accountTags, "account", scope);
    } else {
      return refuse(`viewer.${name} is not allowed; read viewer.zones`);
    }
    if (refusal !== null) {
      return refusal;
    }
  }
  return null;
}

/** viewer.zones(filter: {zoneTag | zoneTag_in}) or viewer.accounts(filter: {accountTag | accountTag_in}). */
function checkScopeNode(
  field: FieldNode,
  kind: CfGraphqlScopeNode["kind"],
  tagKey: string,
  allowedTags: Set<string>,
  label: string,
  scope: QueryScope,
): Check {
  const nodeName = field.name.value;
  const argumentsByName = argumentMap(field.arguments ?? []);
  if (isRefusal(argumentsByName)) {
    return argumentsByName;
  }
  for (const argumentName of argumentsByName.keys()) {
    if (argumentName !== "filter") {
      return refuse(`viewer.${nodeName} takes only a filter`);
    }
  }
  const filterNode = argumentsByName.get("filter");
  if (filterNode === undefined) {
    return refuse(`viewer.${nodeName} needs a filter on ${tagKey}`);
  }
  const filter = literalValue(filterNode);
  if (isRefusal(filter)) {
    return filter;
  }
  if (!isPlainObject(filter)) {
    return refuse(`viewer.${nodeName} filter must be an object`);
  }
  const filterKeys = Object.keys(filter);
  if (filterKeys.length !== 1) {
    return refuse(`viewer.${nodeName} filter must test only ${tagKey} or ${tagKey}_in`);
  }
  const filterKey = filterKeys[0] as string;
  const filterValue = filter[filterKey];
  let tags: unknown[];
  if (filterKey === tagKey) {
    tags = [filterValue];
  } else if (filterKey === `${tagKey}_in`) {
    if (!Array.isArray(filterValue) || filterValue.length === 0) {
      return refuse(`${tagKey}_in must be a non-empty list`);
    }
    tags = filterValue;
  } else {
    return refuse(`viewer.${nodeName} filter must test only ${tagKey} or ${tagKey}_in`);
  }
  const seenTags = new Set<string>();
  for (const tag of tags) {
    if (typeof tag !== "string" || !allowedTags.has(tag)) {
      return refuse(`the query reads a ${label} outside this job`);
    }
    // Cloudflare returns one element per readable tag, so a repeated tag would look like an unreadable one.
    if (seenTags.has(tag)) {
      return refuse(`${tagKey}_in holds a duplicate tag`);
    }
    seenTags.add(tag);
  }
  // Recorded so the Worker can tell when Cloudflare returns fewer elements than the filter named:
  // the token cannot read that zone or account, and the result must not look complete.
  const responseKey = field.alias?.value ?? nodeName;
  scope.scopeNodes.push({ kind, responseKey, expectedCount: seenTags.size });

  if (field.selectionSet === undefined) {
    return refuse(`viewer.${nodeName} needs a selection`);
  }
  const datasetFields = fieldsOf(field.selectionSet);
  if (isRefusal(datasetFields)) {
    return datasetFields;
  }
  for (const datasetField of datasetFields) {
    const datasetRefusal = checkDatasetField(datasetField, scope);
    if (datasetRefusal !== null) {
      return datasetRefusal;
    }
  }
  return null;
}

function checkDatasetField(field: FieldNode, scope: QueryScope): Check {
  const datasetName = field.name.value;
  if (field.selectionSet === undefined && (field.arguments ?? []).length === 0) {
    // A plain scalar of the zone or account node (zoneTag, accountTag) reads no rows.
    return null;
  }
  const datasetColumns = DATASET_COLUMNS.get(datasetName);
  if (datasetColumns === undefined) {
    return refuse(`dataset ${datasetName} is not allowed`);
  }
  if (field.selectionSet === undefined) {
    return refuse(`${datasetName} needs a selection`);
  }
  const argumentsByName = argumentMap(field.arguments ?? []);
  if (isRefusal(argumentsByName)) {
    return argumentsByName;
  }
  for (const argumentName of argumentsByName.keys()) {
    if (!DATASET_ARGUMENTS.has(argumentName)) {
      return refuse(`${datasetName} argument ${argumentName} is not allowed`);
    }
  }

  const limitNode = argumentsByName.get("limit");
  if (limitNode === undefined || limitNode.kind !== Kind.INT) {
    return refuse(`${datasetName} needs a literal limit`);
  }
  const limit = Number(limitNode.value);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > scope.maxRowsPerDataset) {
    return refuse(`${datasetName} limit must be 1-${scope.maxRowsPerDataset}`);
  }
  const orderByNode = argumentsByName.get("orderBy");
  if (orderByNode !== undefined) {
    const orderBy = literalValue(orderByNode);
    if (isRefusal(orderBy)) {
      return orderBy;
    }
    const orderByRefusal = checkOrderBy(orderBy, datasetName, datasetColumns);
    if (orderByRefusal !== null) {
      return orderByRefusal;
    }
  }

  const filterNode = argumentsByName.get("filter");
  if (filterNode === undefined) {
    return refuse(`${datasetName} needs a filter with a time window`);
  }
  const filter = literalValue(filterNode);
  if (isRefusal(filter)) {
    return filter;
  }
  if (!isPlainObject(filter)) {
    return refuse(`${datasetName} filter must be an object`);
  }
  const shapeRefusal = checkFilterTerms(filter, datasetName, datasetColumns, scope);
  if (shapeRefusal !== null) {
    return shapeRefusal;
  }
  const mustTerms = collectMustTerms(filter);
  const windowRefusal = checkWindow(mustTerms, datasetName, scope);
  if (windowRefusal !== null) {
    return windowRefusal;
  }
  if (scope.hosts !== null) {
    const hostRefusal = checkHostBound(mustTerms, datasetName);
    if (hostRefusal !== null) {
      return hostRefusal;
    }
  }

  return checkSelection(field.selectionSet, datasetName, datasetColumns);
}

/** The refusal for a column that is on no list; names the never-allowed kinds so the caller sees why. */
function refuseColumn(column: string, datasetName: string): Refusal {
  if (NEVER_ALLOWED_COLUMN_RE.test(column)) {
    return refuse(`${datasetName} column ${column} is never allowed (query string, referer, cookie, header or metadata)`);
  }
  return refuse(`${datasetName} column ${column} is not allowed`);
}

/** One plain column: no arguments, no sub-selection, no alias. */
function checkPlainColumn(column: FieldNode, allowed: ReadonlySet<string>, datasetName: string): Check {
  const name = column.name.value;
  if (!allowed.has(name)) {
    return refuseColumn(name, datasetName);
  }
  if ((column.arguments ?? []).length > 0 || column.selectionSet !== undefined) {
    return refuse(`${datasetName} column ${name} takes no arguments and no selection`);
  }
  // The Worker cuts every returned clientRequestPath by its key, so an alias must not rename a column.
  if (column.alias !== undefined) {
    return refuse(`${datasetName} column ${name} may not have an alias`);
  }
  return null;
}

/**
 * The selection under a dataset. A rows dataset selects columns directly. A groups dataset selects `count`,
 * `dimensions { columns }` and metric blocks such as `sum { edgeResponseBytes }`.
 */
function checkSelection(selectionSet: SelectionSetNode, datasetName: string, datasetColumns: DatasetColumns): Check {
  const fields = fieldsOf(selectionSet);
  if (isRefusal(fields)) {
    return fields;
  }
  for (const field of fields) {
    const name = field.name.value;
    if (datasetColumns.metricBlocks === null) {
      const columnRefusal = checkPlainColumn(field, datasetColumns.columns, datasetName);
      if (columnRefusal !== null) {
        return columnRefusal;
      }
      continue;
    }
    if (name === "count") {
      const countRefusal = checkPlainColumn(field, new Set(["count"]), datasetName);
      if (countRefusal !== null) {
        return countRefusal;
      }
      continue;
    }
    let blockColumns: ReadonlySet<string> | undefined;
    if (name === "dimensions") {
      blockColumns = datasetColumns.columns;
    } else {
      blockColumns = datasetColumns.metricBlocks.get(name);
    }
    if (blockColumns === undefined) {
      return refuseColumn(name, datasetName);
    }
    if (field.selectionSet === undefined || (field.arguments ?? []).length > 0 || field.alias !== undefined) {
      return refuse(`${datasetName} ${name} needs a selection and takes no arguments or alias`);
    }
    const blockFields = fieldsOf(field.selectionSet);
    if (isRefusal(blockFields)) {
      return blockFields;
    }
    for (const blockField of blockFields) {
      const columnRefusal = checkPlainColumn(blockField, blockColumns, datasetName);
      if (columnRefusal !== null) {
        return columnRefusal;
      }
    }
  }
  return null;
}

/** `orderBy: [count_DESC, datetimeHour_ASC, sum_edgeResponseBytes_DESC]`: every value names an allowed column. */
function checkOrderBy(orderBy: unknown, datasetName: string, datasetColumns: DatasetColumns): Check {
  let values: unknown[];
  if (Array.isArray(orderBy)) {
    values = orderBy;
  } else {
    values = [orderBy];
  }
  for (const value of values) {
    if (typeof value !== "string") {
      return refuse(`${datasetName} orderBy must hold only order values such as datetime_ASC`);
    }
    const match = /^(.+)_(ASC|DESC)$/.exec(value);
    if (match === null) {
      return refuse(`${datasetName} orderBy value ${value} must end in _ASC or _DESC`);
    }
    const column = match[1] as string;
    if (!isOrderableColumn(column, datasetColumns)) {
      return refuseColumn(column, datasetName);
    }
  }
  return null;
}

function isOrderableColumn(column: string, datasetColumns: DatasetColumns): boolean {
  if (datasetColumns.columns.has(column)) {
    return true;
  }
  if (datasetColumns.metricBlocks === null) {
    return false;
  }
  if (column === "count") {
    return true;
  }
  // A metric orders as `<block>_<field>`, for example sum_edgeResponseBytes.
  const separator = column.indexOf("_");
  if (separator <= 0) {
    return false;
  }
  const blockColumns = datasetColumns.metricBlocks.get(column.slice(0, separator));
  if (blockColumns === undefined) {
    return false;
  }
  return blockColumns.has(column.slice(separator + 1));
}

/** Splits a filter key into its field and its operator: `clientRequestHTTPHost_in` -> field + "in". */
function splitFilterKey(key: string): { field: string; operator: string } {
  const separator = key.lastIndexOf("_");
  if (separator > 0) {
    const operator = key.slice(separator + 1);
    if (FILTER_OPERATORS.includes(operator)) {
      return { field: key.slice(0, separator), operator };
    }
  }
  return { field: key, operator: "" };
}

/**
 * Walks every term of a filter, `OR` and `AND` at every depth, and refuses:
 * - a key whose column (the key without its operator suffix) is not on the dataset's list;
 * - a host test other than equality / `_in`, and on a site-scoped job a host outside the job;
 * - a path or user-agent operator that the job's profile does not allow.
 */
function checkFilterTerms(
  filter: Record<string, unknown>,
  datasetName: string,
  datasetColumns: DatasetColumns,
  scope: QueryScope,
): Check {
  for (const [key, value] of Object.entries(filter)) {
    if (key === "AND" || key === "OR") {
      if (!Array.isArray(value) || value.length === 0) {
        return refuse(`${datasetName} filter ${key} must be a non-empty list of filters`);
      }
      for (const element of value) {
        if (!isPlainObject(element)) {
          return refuse(`${datasetName} filter ${key} must hold only filter objects`);
        }
        const nestedRefusal = checkFilterTerms(element, datasetName, datasetColumns, scope);
        if (nestedRefusal !== null) {
          return nestedRefusal;
        }
      }
      continue;
    }
    if (isPlainObject(value) || (Array.isArray(value) && value.some((element) => isPlainObject(element) || Array.isArray(element)))) {
      return refuse(`${datasetName} filter term ${key} must hold a plain value`);
    }
    const { field, operator } = splitFilterKey(key);
    if (!datasetColumns.columns.has(field)) {
      return refuseColumn(field, datasetName);
    }
    if (field === WINDOW_FIELD && operator !== "" && operator !== "in" && operator !== "notin" && operator !== "neq") {
      if (typeof value !== "string" || !isValidDatetime(value)) {
        return refuse(`${datasetName} ${key} must be a UTC time such as 2026-01-01T00:00:00Z`);
      }
    }
    if (field === HOST_FIELD) {
      const hostRefusal = checkHostTerm(key, operator, value, scope.hosts, datasetName);
      if (hostRefusal !== null) {
        return hostRefusal;
      }
    }
    if (field === PATH_FIELD) {
      const pathRefusal = checkPathTerm(key, operator, value, scope.profile, datasetName);
      if (pathRefusal !== null) {
        return pathRefusal;
      }
    }
    if (field === USER_AGENT_FIELD && operator !== "" && operator !== "like") {
      return refuse(`${datasetName} ${key} is not allowed; test ${USER_AGENT_FIELD} or ${USER_AGENT_FIELD}_like`);
    }
  }
  return null;
}

/** Host tests are equality or `_in` in every job; a site-scoped job also limits the values to its hosts. */
function checkHostTerm(key: string, operator: string, value: unknown, hosts: Set<string> | null, datasetName: string): Check {
  let values: unknown[];
  if (operator === "") {
    values = [value];
  } else if (operator === "in") {
    if (!Array.isArray(value) || value.length === 0) {
      return refuse(`${datasetName} ${key} must be a non-empty list`);
    }
    values = value;
  } else {
    return refuse(`${datasetName} ${key} is not allowed; test ${HOST_FIELD} or ${HOST_FIELD}_in`);
  }
  if (hosts === null) {
    return null;
  }
  for (const host of values) {
    if (typeof host !== "string" || !hosts.has(host)) {
      return refuse(`${datasetName} reads a host outside this job`);
    }
  }
  return null;
}

/**
 * Path tests by profile. Both profiles allow equality and `_in`. `fixed` also allows any `_like` / `_notlike`
 * pattern. `open` allows a pattern only in the two coarse forms of OPEN_PATH_PATTERNS, because a free pattern
 * plus counts reads a full path one character at a time.
 */
function checkPathTerm(key: string, operator: string, value: unknown, profile: CfGraphqlReadProfile, datasetName: string): Check {
  if (operator === "" || operator === "in") {
    return null;
  }
  if (operator !== "like" && operator !== "notlike") {
    return refuse(`${datasetName} ${key} is not allowed; test ${PATH_FIELD}, ${PATH_FIELD}_in, _like or _notlike`);
  }
  if (typeof value !== "string") {
    return refuse(`${datasetName} ${key} must be a string pattern`);
  }
  if (profile === "fixed") {
    return null;
  }
  const isCoarsePattern = OPEN_PATH_PATTERNS.some((pattern) => pattern.test(value));
  if (!isCoarsePattern) {
    return refuse(`path-pattern-too-specific: ${datasetName} ${key} in an open job allows only /segment, /segment/% or %.ext`);
  }
  return null;
}

/** The terms that hold for every row: the top-level keys, and the top-level keys of each `AND` element. */
function collectMustTerms(filter: Record<string, unknown>): Array<[string, unknown]> {
  const terms: Array<[string, unknown]> = [];
  for (const [key, value] of Object.entries(filter)) {
    if (key === "OR") {
      continue;
    }
    if (key === "AND" && Array.isArray(value)) {
      for (const element of value) {
        if (isPlainObject(element)) {
          terms.push(...collectMustTerms(element));
        }
      }
      continue;
    }
    terms.push([key, value]);
  }
  return terms;
}

function checkWindow(mustTerms: Array<[string, unknown]>, datasetName: string, scope: QueryScope): Check {
  let windowStart: number | null = null;
  let windowEnd: number | null = null;
  for (const [key, value] of mustTerms) {
    const { field, operator } = splitFilterKey(key);
    if (field !== WINDOW_FIELD || typeof value !== "string") {
      continue;
    }
    const instant = Date.parse(value);
    // Several bounds of one side are all true at once, so the tightest one counts.
    if (operator === "geq" || operator === "gt") {
      if (windowStart === null || instant > windowStart) {
        windowStart = instant;
      }
    }
    if (operator === "leq" || operator === "lt") {
      if (windowEnd === null || instant < windowEnd) {
        windowEnd = instant;
      }
    }
  }
  if (windowStart === null || windowEnd === null) {
    return refuse(`${datasetName} filter needs a time window: ${WINDOW_FIELD}_geq and ${WINDOW_FIELD}_lt (outside any OR)`);
  }
  if (windowEnd - windowStart > scope.maxWindowMilliseconds) {
    return refuse(`${datasetName} time window is wider than this job allows (${scope.maxWindowMilliseconds / 1000} s)`);
  }
  return null;
}

function checkHostBound(mustTerms: Array<[string, unknown]>, datasetName: string): Check {
  // checkFilterTerms has already proved that every host term holds only the job's hosts.
  for (const [key] of mustTerms) {
    if (key === HOST_FIELD || key === `${HOST_FIELD}_in`) {
      return null;
    }
  }
  return refuse(`${datasetName} filter needs a host test (${HOST_FIELD} or ${HOST_FIELD}_in, outside any OR) on a site-scoped job`);
}

function isValidDatetime(value: string): boolean {
  if (!DATETIME_RE.test(value)) {
    return false;
  }
  return Number.isFinite(Date.parse(value));
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function argumentMap(argumentNodes: readonly ArgumentNode[]): Map<string, ValueNode> | Refusal {
  const byName = new Map<string, ValueNode>();
  for (const argumentNode of argumentNodes) {
    const name = argumentNode.name.value;
    if (byName.has(name)) {
      return refuse(`argument ${name} is given twice`);
    }
    byName.set(name, argumentNode.value);
  }
  return byName;
}

/**
 * A literal argument value as plain data. A variable is refused, and so is a key given twice in one object:
 * the parser accepts `{a: 1, a: 2}`, and the Worker must not guess which one Cloudflare uses.
 */
function literalValue(node: ValueNode): unknown {
  switch (node.kind) {
    case Kind.VARIABLE:
      return refuse("variables are not allowed; write every value into the query");
    case Kind.INT:
      return Number(node.value);
    case Kind.FLOAT:
      return Number(node.value);
    case Kind.STRING:
      return node.value;
    case Kind.BOOLEAN:
      return node.value;
    case Kind.NULL:
      return null;
    case Kind.ENUM:
      return node.value;
    case Kind.LIST: {
      const items: unknown[] = [];
      for (const itemNode of node.values) {
        const item = literalValue(itemNode);
        if (isRefusal(item)) {
          return item;
        }
        items.push(item);
      }
      return items;
    }
    case Kind.OBJECT: {
      // A prototype-less object, so a key such as `__proto__` becomes an own key and not the prototype.
      // Otherwise the term would be invisible to Object.keys in every check, but print() would still send it.
      const object: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
      for (const fieldNode of node.fields) {
        const key = fieldNode.name.value;
        // No Cloudflare input field starts with "__"; refuse such keys so no check depends on how
        // JavaScript treats special property names.
        if (key.startsWith("__")) {
          return refuse(`filter key ${key} is not allowed`);
        }
        if (Object.prototype.hasOwnProperty.call(object, key)) {
          return refuse(`filter key ${key} is given twice`);
        }
        const fieldValue = literalValue(fieldNode.value);
        if (isRefusal(fieldValue)) {
          return fieldValue;
        }
        object[key] = fieldValue;
      }
      return object;
    }
    default:
      return refuse("unsupported value in the query");
  }
}
