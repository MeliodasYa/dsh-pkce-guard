/**
 * OAuth 2.1 & OIDC PKCE static scanner (zero dependencies).
 */
import path from "node:path";

const EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py"]);

export function isEligibleFile(filePath) {
  const norm = String(filePath || "").toLowerCase();
  if (norm.endsWith(".d.ts") || norm.endsWith(".min.js")) return false;
  return EXTS.has(path.extname(norm));
}

function codeLines(text, ext) {
  let src = String(text || "");
  if (ext !== ".py") src = src.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, " "));
  return src.split(/\r?\n/).map((line) => (ext === ".py" ? line.replace(/(^|\s)#.*$/, "$1") : line.replace(/(^|[^:"'`\\])\/\/.*$/, "$1")));
}

export function scanText(rawText, fileLabel = "src/oauth.ts") {
  const ext = path.extname(String(fileLabel).toLowerCase());
  const rawLines = String(rawText || "").split(/\r?\n/);
  const lines = codeLines(rawText, ext);
  const findings = [];
  const push = (ruleId, severity, i, col, message, fixHint) => {
    findings.push({ ruleId, severity, file: fileLabel, line: i + 1, column: Math.max(1, col + 1), snippet: String(rawLines[i] || "").trim().slice(0, 140), message, fixHint });
  };
  const win = (a, b) => lines.slice(Math.max(0, a), Math.min(lines.length, b + 1)).join("\n");

  for (let i = 0; i < lines.length; i += 1) {
    const code = lines[i];
    if (!code.trim()) continue;

    // 1. OAUTH_IMPLICIT_FLOW_OR_URL_TOKEN
    const impM = /\bresponse_type\s*(?:=|:)\s*["']?(?:token|id_token\s+token)\b|(?:redirect|location\.href)\s*(?:\(|=)\s*[^;\n]*[?&]access_token=/.exec(code);
    if (impM) {
      push("OAUTH_IMPLICIT_FLOW_OR_URL_TOKEN", "CRITICAL", i, impM.index,
        "OAuth implicit grant or URL-fragment/query `access_token` exposes bearer tokens in browser history, Referer headers, and server logs.",
        "Switch to Authorization Code + S256 PKCE (`response_type=code`) and exchange codes server-side via POST body.");
    }

    // 2. OAUTH_MISSING_OR_PLAIN_PKCE
    const plainM = /\bcode_challenge_method\s*(?:=|:)\s*["']?plain\b/.exec(code);
    const authM = /\/oauth2?\/authorize\b|response_type\s*=\s*["']?code\b|response_type\s*:\s*["']code["']/.exec(code);
    if (plainM) {
      push("OAUTH_MISSING_OR_PLAIN_PKCE", "CRITICAL", i, plainM.index,
        "`code_challenge_method=plain` sends the raw PKCE verifier over redirects, defeating PKCE interception protection.",
        "Always compute SHA-256 base64url challenge and set `code_challenge_method=S256`.");
    } else if (authM && !/buildAuthorizationUrl|assertAllowedRedirectUri/.test(win(i - 4, i + 4))) {
      const w = win(i - 3, i + 8);
      if (!/\bcode_challenge\b/.test(w)) {
        push("OAUTH_MISSING_OR_PLAIN_PKCE", "CRITICAL", i, authM.index,
          "Authorization Code request omits `code_challenge` (PKCE), leaving callbacks vulnerable to code interception.",
          "Include `code_challenge` and `code_challenge_method=S256` on every authorization request.");
      }
    }

    // 3. OAUTH_MISSING_STATE_CSRF_CHECK
    const tokM = /grant_type\s*[:=]\s*["']authorization_code["']|\bexchangeCodeForSession\s*\(|\bfetch_token\s*\(/.exec(code);
    if (tokM) {
      const w = win(i - 12, i + 6);
      const usesReqCode = /(?:req\.query\.code|request\.args(?:\.get)?\([^)]*["']code["']|searchParams\.get\(\s*["']code["']\s*\))/.test(w);
      const checksState = /\b(?:expectedState|oauth_state|verifyOAuthState|verifyState|timingSafeEqual|compare_digest)\b|state\s*!==|state\s*!=/.test(w);
      if (usesReqCode && !checksState) {
        push("OAUTH_MISSING_STATE_CSRF_CHECK", "HIGH", i, tokM.index,
          "OAuth callback exchanges an authorization `code` from request query parameters without verifying CSRF `state`.",
          "Bind an HMAC-signed or session-stored `state` nonce and verify it with constant-time comparison before token exchange.");
      }
    }

    // 4. OAUTH_LOOSE_REDIRECT_URI_MATCH
    const redM = /\b(?:redirect_uri|redirectUri|callbackUrl)\s*\.(?:startsWith|includes|endsWith)\s*\(/.exec(code);
    if (redM) {
      push("OAUTH_LOOSE_REDIRECT_URI_MATCH", "HIGH", i, redM.index,
        "Substring/prefix matching on `redirect_uri` (`.startsWith`/`.includes`) permits open redirectors like `https://trusted.example.com.attacker.test`.",
        "Parse via `new URL()` and match `url.origin + url.pathname` exactly against a static allowlist.");
    }

    // 5. OIDC_UNVERIFIED_ID_TOKEN_PAYLOAD
    const idM = /\b(?:id_token|idToken)\s*\.split\s*\(\s*["']\.["']\s*\)\s*\[\s*1\s*\]/.exec(code);
    if (idM) {
      push("OIDC_UNVERIFIED_ID_TOKEN_PAYLOAD", "CRITICAL", i, idM.index,
        "Decoding OIDC `id_token` via `.split('.')[1]` skips JWS signature, issuer (`iss`), audience (`aud`), and `nonce` verification.",
        "Verify the JWT signature against the IdP JWKS and validate `iss`, `aud`, `exp`, and `nonce` before trusting claims.");
    }
  }

  return findings;
}
