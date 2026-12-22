// Fixture for dy-no-import-from-policy-fixtures (agency-orchestrator#80).

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import fixture from "../.policy-as-code/.semgrep/dy-uncapped-request-body";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import * as helpers from "../.policy-as-code/.semgrep/helpers";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
const legacy = require("../.policy-as-code/.semgrep/legacy");

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import { handler } from "../.policy-as-code/.semgrep/handler";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import "../.policy-as-code/.semgrep/side-effect";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
export { reexported } from "../.policy-as-code/.semgrep/reexport";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
export * from "../.policy-as-code/.semgrep/reexport-all";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
const lazy = import("../.policy-as-code/.semgrep/lazy");

// Jason-Hulme/doubleyoup#772: the forms the first version missed.

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import upper from "../.POLICY-AS-CODE/.semgrep/upper";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import escaped from "../\x2epolicy-as-code/.semgrep/escaped";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import unicodeEscaped from "./\u{2e}\u{2e}/fixture";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import moduleTs from "./not-scanned.mts";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
const commonTs = require("./not-scanned.cts");

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
const withOptions = import("../.policy-as-code/.semgrep/data.json", { with: { type: "json" } });

// semgrep folds constant pieces into one literal, so the path rule reads the joined path.
// ruleid: dy-no-import-from-policy-fixtures
const joined = import("../.policy" + "-as-code/.semgrep/joined");

// ruleid: dy-no-computed-module-path, dy-no-policy-fixture-path-in-source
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

// The forms the review of PR #219 asked about, and one that semgrep's parser cannot read.

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import defaultAndNamed, { namedToo } from "../.policy-as-code/.semgrep/default-and-named";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import type { TypeOnly } from "../.policy-as-code/.semgrep/type-only";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
export * as namespaced from "../.policy-as-code/.semgrep/namespaced";

// ruleid: dy-no-import-from-policy-fixtures, dy-no-policy-fixture-path-in-source
import requiredAlias = require("../.policy-as-code/.semgrep/import-equals");

// semgrep 1.183 cannot parse this statement and skips it, so only the text rule sees it.
// ruleid: dy-no-policy-fixture-path-in-source
export * from "../.policy-as-code/.semgrep/with-attributes" with { type: "json" };

// ok: dy-no-policy-fixture-path-in-source
const notAModulePath = "see .policy-as-code/README.md";

export { defaultAndNamed, namedToo, requiredAlias, notAModulePath, keyMagic };
export type { TypeOnly };

// ok: dy-no-policy-fixture-path-in-source
const keyMagic = Buffer.from("openssh-key-v1\0");
