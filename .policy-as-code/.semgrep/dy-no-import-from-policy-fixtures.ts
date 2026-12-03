// Fixture for dy-no-import-from-policy-fixtures (agency-orchestrator#80).

// ruleid: dy-no-import-from-policy-fixtures
import fixture from "../.policy-as-code/.semgrep/dy-uncapped-request-body";

// ruleid: dy-no-import-from-policy-fixtures
import * as helpers from "../.policy-as-code/.semgrep/helpers";

// ruleid: dy-no-import-from-policy-fixtures
const legacy = require("../.policy-as-code/.semgrep/legacy");

// ruleid: dy-no-import-from-policy-fixtures
import { handler } from "../.policy-as-code/.semgrep/handler";

// ruleid: dy-no-import-from-policy-fixtures
import "../.policy-as-code/.semgrep/side-effect";

// ruleid: dy-no-import-from-policy-fixtures
export { reexported } from "../.policy-as-code/.semgrep/reexport";

// ruleid: dy-no-import-from-policy-fixtures
export * from "../.policy-as-code/.semgrep/reexport-all";

// ruleid: dy-no-import-from-policy-fixtures
const lazy = import("../.policy-as-code/.semgrep/lazy");

// ok: dy-no-import-from-policy-fixtures
import json from "./json";

// ok: dy-no-import-from-policy-fixtures
const other = require("./other");

export { fixture, helpers, legacy, json, other, handler, lazy };
