// Fixture for dy-waf-raw-query-or-cookie-exemption.yaml.

// ── Raw query and cookie tests ──────────────────────────────────────────────────────────────
export function loginGate(): string {
  return [
    '(starts_with(http.request.uri.path, "/wp-admin/")',
    // ruleid: dy-waf-raw-query-or-cookie-exemption
    'and not (http.cookie contains "wordpress_logged_in_"))',
  ].join(" ");
}

export function queryBan(query: string): string {
  // ruleid: dy-waf-raw-query-or-cookie-exemption
  return `(http.request.uri.query contains "${query}")`;
}

export function cacheExpression(cookieFragment: string): string {
  // ruleid: dy-waf-raw-query-or-cookie-exemption
  return `not http.cookie contains "${cookieFragment}"`;
}

// ── Tests on values the visitor cannot forge, and comments ──────────────────────────────────
export function argumentBan(name: string): string {
  // ok: dy-waf-raw-query-or-cookie-exemption
  return `any(http.request.uri.args.names[*] == "${name}")`;
}

export function bypassWithCookie(fragment: string): string {
  // A cookie test that ADDS a match (a cache bypass), with no `not`, is not an exemption.
  // ok: dy-waf-raw-query-or-cookie-exemption
  return `http.cookie contains "${fragment}"`;
}

// ok: dy-waf-raw-query-or-cookie-exemption
//   site query (http.request.uri.query contains "add-to-cart=" and lower(http.host) in {"a.example.com"})
export const documented = true;
