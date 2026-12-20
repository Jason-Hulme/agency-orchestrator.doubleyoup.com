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

// Jason-Hulme/doubleyoup#772: the forms the first version missed.

// ruleid: dy-no-import-from-policy-fixtures
import upper from "../.POLICY-AS-CODE/.semgrep/upper";

// ruleid: dy-no-import-from-policy-fixtures
import escaped from "../\x2epolicy-as-code/.semgrep/escaped";

// ruleid: dy-no-import-from-policy-fixtures
import unicodeEscaped from "./\u{2e}\u{2e}/fixture";

// ruleid: dy-no-import-from-policy-fixtures
import moduleTs from "./not-scanned.mts";

// ruleid: dy-no-import-from-policy-fixtures
const commonTs = require("./not-scanned.cts");

// ruleid: dy-no-import-from-policy-fixtures
const withOptions = import("../.policy-as-code/.semgrep/data.json", { with: { type: "json" } });

// semgrep folds constant pieces into one literal, so the path rule reads the joined path.
// ruleid: dy-no-import-from-policy-fixtures
const joined = import("../.policy" + "-as-code/.semgrep/joined");

// ruleid: dy-no-computed-module-path
const templated = import(`../.policy-as-code/${upper}`);

// ruleid: dy-no-import-from-policy-fixtures
const templatedPieces = import(`../.pol${"icy"}-as-code/.semgrep/pieces`);

// ruleid: dy-no-computed-module-path
const fromVariable = require(escaped);

// ok: dy-no-import-from-policy-fixtures
import json from "./json";

// ok: dy-no-import-from-policy-fixtures
import scriptHelper from "./fixtures/helper.mjs";

// ok: dy-no-computed-module-path
const plainLazy = import("./plain-lazy");

// ok: dy-no-import-from-policy-fixtures
const other = require("./other");

export {
  fixture,
  helpers,
  legacy,
  json,
  other,
  handler,
  lazy,
  unicodeEscaped,
  moduleTs,
  commonTs,
  withOptions,
  joined,
  templated,
  templatedPieces,
  fromVariable,
  scriptHelper,
  plainLazy,
};
