// Module loader hooks for the proof:media* scripts, which import the Worker source (src/*.ts) in Node.
// Register it with: register("./proof-loader.mjs", import.meta.url)  (node:module).
//
// 1. The Worker source imports "./x.js" for its "./x.ts" files (bundler resolution). Map that to the .ts file; Node
//    then strips the types itself (Node 22.18 or newer; strip-only mode, so src/ must use no parameter properties).
// 2. The Worker source imports "cloudflare:*" modules, which only exist in the Workers runtime. Node has no such
//    scheme, so serve a stub for each. The proofs never call these: they only reach the media code, and a stub that
//    is called by mistake throws a clear error instead of acting.
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

const CLOUDFLARE_STUB_PREFIX = "doubleyoup-proof-stub:";

const CLOUDFLARE_STUB_SOURCES = {
  "cloudflare:workers": `
export class DurableObject {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}
export class WorkerEntrypoint {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }
}
`,
  "cloudflare:sockets": `
export function connect() {
  throw new Error("cloudflare:sockets is not available in the Node proof scripts");
}
`,
};

export async function resolve(specifier, context, nextResolve) {
  if (specifier.startsWith("cloudflare:")) {
    if (CLOUDFLARE_STUB_SOURCES[specifier] === undefined) {
      throw new Error(`proof-loader: no stub for ${specifier}`);
    }
    return { url: CLOUDFLARE_STUB_PREFIX + specifier, shortCircuit: true };
  }

  const importerIsTypeScript = context.parentURL !== undefined && context.parentURL.endsWith(".ts");
  if (importerIsTypeScript && specifier.startsWith(".") && specifier.endsWith(".js")) {
    const typeScriptUrl = new URL(specifier.slice(0, -3) + ".ts", context.parentURL);
    if (existsSync(fileURLToPath(typeScriptUrl))) {
      return nextResolve(typeScriptUrl.href, context);
    }
  }
  return nextResolve(specifier, context);
}

export async function load(url, context, nextLoad) {
  if (url.startsWith(CLOUDFLARE_STUB_PREFIX)) {
    const specifier = url.slice(CLOUDFLARE_STUB_PREFIX.length);
    return { format: "module", source: CLOUDFLARE_STUB_SOURCES[specifier], shortCircuit: true };
  }
  return nextLoad(url, context);
}
