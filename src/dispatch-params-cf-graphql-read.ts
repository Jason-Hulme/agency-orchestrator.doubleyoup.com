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

// ── The one switch that genius decides (doubleyoup#903, open question) ─────────────────────────────────
// `_like` / `_notlike` on a path field (clientRequestPath, clientRefererPath, ...) can reveal full paths as
// counts, one character at a time. Until genius decides, the Worker refuses them. Flip this to true to allow
// them; no other code depends on the value.
export const ALLOW_PATH_LIKE_FILTERS = false;

// ── Hard ceilings: a job may ask for less, never for more ─────────────────────────────────────────────────
/** The widest time window of one dataset filter (the epic caps reads at 24 hours). */
export const CF_GRAPHQL_MAX_WINDOW_SECONDS_CEILING = 24 * 60 * 60;
/** The most rows one dataset may return (Cloudflare's own limit for the adaptive datasets). */
export const CF_GRAPHQL_MAX_ROWS_CEILING = 10_000;
/** The most Cloudflare requests of one job: the query plus retries after a 429, a 5xx or a network error. */
export const CF_GRAPHQL_MAX_REQUESTS_CEILING = 3;
/** The largest Cloudflare response the Worker reads into memory. */
export const CF_GRAPHQL_MAX_RESPONSE_BYTES_CEILING = 8 * 1024 * 1024;
/** The longest run of one job, all requests included. Well below the orchestrator's 90 s dispatch timeout. */
export const CF_GRAPHQL_TIMEOUT_MS_CEILING = 30_000;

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

/**
 * The datasets a job may read. Each one filters its rows by the `datetime` field, which the window check uses.
 * `firewallEventsAdaptive` and `httpRequestsAdaptiveGroups` are the ones the app tools need
 * (get_firewall_events, get_ip_activity); the other two are their row / group twins.
 */
const ALLOWED_DATASETS = new Set([
  "firewallEventsAdaptive",
  "firewallEventsAdaptiveGroups",
  "httpRequestsAdaptive",
  "httpRequestsAdaptiveGroups",
]);
const DATASET_ARGUMENTS = new Set(["filter", "limit", "orderBy"]);
const WINDOW_FIELD = "datetime";
const HOST_FIELD = "clientRequestHTTPHost";
const FILTER_OPERATORS = ["geq", "gt", "leq", "lt", "neq", "in", "notin", "like", "notlike", "has", "hasany", "hasall"];

export interface CfGraphqlReadParams {
  /** The checked query, printed from its syntax tree. This is the text the Worker sends. */
  query: string;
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
  const maxRowsPerDataset = readLimit(record, "maxRowsPerDataset", CF_GRAPHQL_MAX_ROWS_CEILING);
  if (isRefusal(maxRowsPerDataset)) {
    return maxRowsPerDataset;
  }
  const maxRequests = readLimit(record, "maxRequests", CF_GRAPHQL_MAX_REQUESTS_CEILING);
  if (isRefusal(maxRequests)) {
    return maxRequests;
  }
  const maxResponseBytes = readLimit(record, "maxResponseBytes", CF_GRAPHQL_MAX_RESPONSE_BYTES_CEILING);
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
      refusal = checkScopeNode(viewerField, "zoneTag", scope.zoneTags, "zone", scope);
    } else if (name === "accounts") {
      if (scope.accountTags.size === 0) {
        return refuse("this job does not allow an accounts read");
      }
      refusal = checkScopeNode(viewerField, "accountTag", scope.accountTags, "account", scope);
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
function checkScopeNode(field: FieldNode, tagKey: string, allowedTags: Set<string>, label: string, scope: QueryScope): Check {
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
  for (const tag of tags) {
    if (typeof tag !== "string" || !allowedTags.has(tag)) {
      return refuse(`the query reads a ${label} outside this job`);
    }
  }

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
  if (!ALLOWED_DATASETS.has(datasetName)) {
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
  const shapeRefusal = checkFilterTerms(filter, datasetName, scope);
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

  // The selection under a dataset only picks columns. A nested field with arguments or a nested dataset is
  // not part of any dataset that the app reads, so it is refused rather than reasoned about.
  return checkColumns(field.selectionSet, datasetName);
}

function checkColumns(selectionSet: SelectionSetNode, datasetName: string): Check {
  const columns = fieldsOf(selectionSet);
  if (isRefusal(columns)) {
    return columns;
  }
  for (const column of columns) {
    if ((column.arguments ?? []).length > 0) {
      return refuse(`${datasetName} column ${column.name.value} may not take arguments`);
    }
    if (column.selectionSet !== undefined) {
      const nestedRefusal = checkColumns(column.selectionSet, datasetName);
      if (nestedRefusal !== null) {
        return nestedRefusal;
      }
    }
  }
  return null;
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
 * Walks every term of a filter, `OR` and `AND` included, and refuses the operators that the scope does not
 * allow anywhere: host tests other than equality / `_in` on a site-scoped job, and `_like` on a path field
 * while ALLOW_PATH_LIKE_FILTERS is off.
 */
function checkFilterTerms(filter: Record<string, unknown>, datasetName: string, scope: QueryScope): Check {
  for (const [key, value] of Object.entries(filter)) {
    if (key === "AND" || key === "OR") {
      if (!Array.isArray(value) || value.length === 0) {
        return refuse(`${datasetName} filter ${key} must be a non-empty list of filters`);
      }
      for (const element of value) {
        if (!isPlainObject(element)) {
          return refuse(`${datasetName} filter ${key} must hold only filter objects`);
        }
        const nestedRefusal = checkFilterTerms(element, datasetName, scope);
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
    if (field === WINDOW_FIELD && operator !== "" && operator !== "in" && operator !== "notin" && operator !== "neq") {
      if (typeof value !== "string" || !isValidDatetime(value)) {
        return refuse(`${datasetName} ${key} must be a UTC time such as 2026-01-01T00:00:00Z`);
      }
    }
    if (scope.hosts !== null && field === HOST_FIELD) {
      const hostRefusal = checkHostTerm(key, operator, value, scope.hosts, datasetName);
      if (hostRefusal !== null) {
        return hostRefusal;
      }
    }
    const isLikeOperator = operator === "like" || operator === "notlike";
    if (isLikeOperator && field.endsWith("Path") && !ALLOW_PATH_LIKE_FILTERS) {
      return refuse(`${datasetName} ${key} is not allowed: _like on a path field is switched off`);
    }
  }
  return null;
}

function checkHostTerm(key: string, operator: string, value: unknown, hosts: Set<string>, datasetName: string): Check {
  let values: unknown[];
  if (operator === "") {
    values = [value];
  } else if (operator === "in") {
    if (!Array.isArray(value) || value.length === 0) {
      return refuse(`${datasetName} ${key} must be a non-empty list`);
    }
    values = value;
  } else {
    return refuse(`${datasetName} ${key} is not allowed on a site-scoped job; test ${HOST_FIELD} or ${HOST_FIELD}_in`);
  }
  for (const host of values) {
    if (typeof host !== "string" || !hosts.has(host)) {
      return refuse(`${datasetName} reads a host outside this job`);
    }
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
