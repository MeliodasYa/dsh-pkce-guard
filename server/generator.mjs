/**
 * Zero-dependency S256 PKCE, timing-safe HMAC state & exact redirect_uri helper generator.
 */
function parseKv(input) {
  const out = {};
  for (const part of String(input || "").trim().split(/\s+/)) {
    const idx = part.indexOf("=");
    if (idx > 0) out[part.slice(0, idx).trim()] = part.slice(idx + 1).trim();
  }
  return out;
}

function assertHttpsOrLocal(raw, label) {
  let u;
  try { u = new URL(raw); } catch { throw new Error(`Invalid ${label} URL.`); }
  const isLocal = u.protocol === "http:" && (u.hostname === "localhost" || u.hostname === "127.0.0.1");
  if (u.protocol !== "https:" && !isLocal) throw new Error(`${label} must use https:// (or http://localhost).`);
  if (u.username || u.password || u.hash) throw new Error(`${label} must not contain credentials or fragments.`);
  return u;
}

export function generate({ input = "" } = {}) {
  const kv = parseKv(input);
  const issuer = kv.issuer || "";
  const clientId = kv.clientId || "web-client";
  const redirectUri = kv.redirectUri || "";
  if (!issuer || !redirectUri) {
    return { ok: false, error: "Provide 'issuer=https://... clientId=... redirectUri=https://...'." };
  }
  let issUrl;
  let redUrl;
  try {
    issUrl = assertHttpsOrLocal(issuer, "issuer");
    redUrl = assertHttpsOrLocal(redirectUri, "redirectUri");
  } catch (err) {
    return { ok: false, error: String(err.message || err) };
  }
  if (!/^[A-Za-z0-9._-]{2,64}$/.test(clientId)) {
    return { ok: false, error: "Invalid clientId format." };
  }

  const normalizedIssuer = issUrl.toString().replace(/\/$/, "");
  const normalizedRedirect = `${redUrl.origin}${redUrl.pathname}`;
  const code = `import crypto from "node:crypto";

export const OAUTH_CONFIG = Object.freeze({
  issuer: ${JSON.stringify(normalizedIssuer)},
  authorizationEndpoint: ${JSON.stringify(normalizedIssuer + "/authorize")},
  clientId: ${JSON.stringify(clientId)},
  allowedRedirectUris: Object.freeze([${JSON.stringify(normalizedRedirect)}]),
});

export function createPkcePair() {
  const verifier = crypto.randomBytes(32).toString("base64url");
  const challenge = crypto.createHash("sha256").update(verifier).digest("base64url");
  return { verifier, challenge, method: "S256" };
}

export function signOAuthState(secret, data = {}) {
  if (!secret || String(secret).length < 16) throw new Error("State signing secret must be at least 16 chars.");
  const payload = Buffer.from(JSON.stringify({ ...data, iat: Date.now(), nonce: crypto.randomBytes(16).toString("base64url") })).toString("base64url");
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("base64url");
  return \`\${payload}.\${sig}\`;
}

export function verifyOAuthState(secret, token, maxAgeMs = 600_000) {
  const parts = String(token || "").split(".");
  if (parts.length !== 2) return { ok: false, reason: "malformed-state" };
  const [payloadB64, sigB64] = parts;
  const expected = crypto.createHmac("sha256", secret).update(payloadB64).digest("base64url");
  const a = Buffer.from(sigB64, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { ok: false, reason: "bad-signature" };
  let data;
  try { data = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")); } catch { return { ok: false, reason: "bad-json" }; }
  if (!Number.isFinite(data?.iat) || Date.now() - data.iat > maxAgeMs) return { ok: false, reason: "expired-state" };
  return { ok: true, data };
}

export function assertAllowedRedirectUri(candidate, allowlist = OAUTH_CONFIG.allowedRedirectUris) {
  const u = new URL(String(candidate || ""));
  if (u.username || u.password || u.hash) throw new Error("Redirect URI cannot contain credentials or fragments.");
  const exact = \`\${u.origin}\${u.pathname}\`;
  if (!allowlist.includes(exact)) throw new Error(\`Untrusted redirect_uri: \${exact}\`);
  return exact;
}

export function buildAuthorizationUrl({ state, challenge, nonce, scope = "openid profile" }) {
  if (!state || !challenge || !nonce) throw new Error("state, challenge, and nonce are required.");
  const url = new URL(OAUTH_CONFIG.authorizationEndpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", OAUTH_CONFIG.clientId);
  url.searchParams.set("redirect_uri", assertAllowedRedirectUri(OAUTH_CONFIG.allowedRedirectUris[0]));
  url.searchParams.set("scope", scope);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", challenge);
  url.searchParams.set("code_challenge_method", "S256");
  return url.toString();
}
`;
  return { ok: true, issuer: normalizedIssuer, redirectUri: normalizedRedirect, code };
}
