// Fixture for dy-no-import-from-policy-fixtures (agency-orchestrator#80).

// ruleid: dy-no-import-from-policy-fixtures
import fixture from "../.policy-as-code/.semgrep/dy-uncapped-request-body";

// ruleid: dy-no-import-from-policy-fixtures
import * as helpers from "../.policy-as-code/.semgrep/helpers";

// ruleid: dy-no-import-from-policy-fixtures
const legacy = require("../.policy-as-code/.semgrep/legacy");

// ok: dy-no-import-from-policy-fixtures
import json from "./json";

// ok: dy-no-import-from-policy-fixtures
const other = require("./other");

export { fixture, helpers, legacy, json, other };
