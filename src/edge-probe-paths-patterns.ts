// The Tier 1 probe-path patterns of the owned rule `doubleyoup-probe-paths` (hub#835 Part B).
//
// THIS FILE IS DATA. The builder (`buildProbePathsRule` in edge-waf-sync.ts) turns it into the rule expression; no pattern
// text lives in the builder. A later job may propose additions here (hub#835 Part B, item 6), so the
// list stays a plain reviewable diff.
//
// Every pattern had a clean false-positive check on a production agency zone (7 days; 30 days for the root files).
// Tier 2 patterns (autodiscover, other software stacks, `.php` outside `/wp-*`) are NOT here: each needs
// its 30-day check first. Left out on purpose, because a real site can use them: `/api/`, `/graphql`,
// `/_next/`, `/wordpress`, `/wp`, `/old`, `/backup`, `/admin`, `/.well-known/*`,
// `/apple-touch-icon*.png`, `/ads.txt`, `/llms.txt`, and plugin-folder probes.
//
// Values must not contain `"` or `\`: the builder puts each one inside a quoted Rules-language string
// as it is (a test pins this).

export interface ProbePathPhpFolder {
  /** A lowercase folder prefix with both slashes, e.g. "/wp-includes/". */
  prefix: string;
  /** Lowercase full paths under the prefix that stay open (real WordPress entry points). */
  exceptPaths: readonly string[];
}

export interface ProbePathPatterns {
  /**
   * A dot segment: the lowercased path contains `contains` ("/."), unless it also contains one of
   * `exceptContains` (`/.well-known/` for ACME and custom-hostname checks; `/./` and `/../`, which real
   * asset URLs use).
   */
  dotSegment: {
    contains: string;
    exceptContains: readonly string[];
    /**
     * The same dot segment, percent-encoded, tested on the RAW (undecoded) lowercased path. Cloudflare's
     * URL normalization decodes `%2e` before `http.request.uri.path`; this covers a zone without it.
     */
    encodedContains: string;
  };
  /** Lowercase substrings blocked anywhere in the lowercased path. */
  containsAnywhere: readonly string[];
  /** File extensions (lowercase, without the dot) blocked wherever they are. */
  extensions: readonly string[];
  /** Folders where a `.php` file is never a real entry point. */
  phpFolders: readonly ProbePathPhpFolder[];
  /** Exact lowercase root paths. An exact list, never "any root .json": /manifest.json stays open. */
  rootFiles: readonly string[];
}

export const PROBE_PATH_PATTERNS: ProbePathPatterns = {
  dotSegment: {
    contains: "/.",
    exceptContains: ["/.well-known/", "/./", "/../"],
    encodedContains: "/%2e",
  },
  containsAnywhere: ["wp-config"],
  extensions: [
    // Database dumps, backups and editor leftovers.
    "sql",
    "bak",
    "old",
    "orig",
    "swp",
    "save",
    "backup",
    // Archives.
    "zip",
    "gz",
    "tar",
    "tgz",
    "rar",
    "7z",
    // PHP variants the cell's nginx never runs as PHP.
    "php7",
    "php5",
    "phtml",
    "phar",
  ],
  phpFolders: [
    { prefix: "/wp-content/uploads/", exceptPaths: [] },
    {
      prefix: "/wp-includes/",
      exceptPaths: ["/wp-includes/js/tinymce/wp-tinymce.php", "/wp-includes/ms-files.php"],
    },
  ],
  rootFiles: [
    "/config.json",
    "/meta.json",
    "/swagger.json",
    "/package.json",
    "/composer.json",
    "/composer.lock",
    "/appsettings.json",
    "/config.yml",
    "/docker-compose.yml",
    "/dockerfile",
    "/procfile",
    "/web.config",
    "/trace.axd",
    "/server-status",
    "/-wpe-cdncheck-",
  ],
};
