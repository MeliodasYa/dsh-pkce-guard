import assert from "node:assert/strict";
import crypto from "node:crypto";
import test from "node:test";
import { apply as applyPlugin } from "../index.mjs";
import { generate } from "../server/generator.mjs";
import { scanText } from "../server/scanner.mjs";

test("Catches implicit flow, plain/missing PKCE, missing state CSRF, loose redirect & unverified id_token", () => {
  const dirty = `
export function startLogin(res) {
  const a = { response_type: "token", client_id: "c1" };
  const url = "https://idp.example.com/oauth/authorize?response_type=code&code_challenge_method=plain&code_challenge=abc";
  const url2 = "https://idp.example.com/oauth2/authorize?response_type=code&client_id=c1";
  return { a, url, url2 };
}
export async function callback(req, res) {
  const code = req.query.code;
  const redirectUri = req.query.next;
  if (!redirectUri.startsWith("https://app.example.com")) throw new Error("bad");
  const claims = JSON.parse(atob(req.body.id_token.split(".")[1]));
  const resp = await fetch("https://idp.example.com/token", {
    method: "POST",
    body: JSON.stringify({ grant_type: "authorization_code", code }),
  });
  return { claims, resp };
}
`;
  const rules = new Set(scanText(dirty, "src/oauth.ts").map((f) => f.ruleId));
  for (const r of [
    "OAUTH_IMPLICIT_FLOW_OR_URL_TOKEN",
    "OAUTH_MISSING_OR_PLAIN_PKCE",
    "OAUTH_LOOSE_REDIRECT_URI_MATCH",
    "OIDC_UNVERIFIED_ID_TOKEN_PAYLOAD",
    "OAUTH_MISSING_STATE_CSRF_CHECK",
  ]) {
    assert.ok(rules.has(r), r);
  }
});

test("Generates S256 PKCE, timing-safe HMAC state & exact redirect validator cleanly", async () => {
  assert.equal(generate({ input: "issuer=http://insecure.example.com redirectUri=https://app.example.com/cb" }).ok, false);
  const res = generate({
    input: "issuer=https://auth.example.com clientId=portal redirectUri=https://app.example.com/oauth/callback",
  });
  assert.equal(res.ok, true);
  assert.equal(scanText(res.code, "oauth-flow.mjs").length, 0);

  const mod = await import("data:text/javascript," + encodeURIComponent(res.code));
  const pkce = mod.createPkcePair();
  assert.equal(pkce.method, "S256");
  assert.equal(pkce.challenge, crypto.createHash("sha256").update(pkce.verifier).digest("base64url"));

  const hmacKey = "k".repeat(32);
  const state = mod.signOAuthState(hmacKey, { returnTo: "/home" });
  const verified = mod.verifyOAuthState(hmacKey, state);
  assert.equal(verified.ok, true);
  assert.equal(verified.data.returnTo, "/home");
  assert.equal(mod.verifyOAuthState(hmacKey, state + "x").ok, false);

  assert.equal(mod.assertAllowedRedirectUri("https://app.example.com/oauth/callback"), "https://app.example.com/oauth/callback");
  assert.throws(() => mod.assertAllowedRedirectUri("https://app.example.com.attacker.test/oauth/callback"));

  const authUrl = new URL(mod.buildAuthorizationUrl({ state, challenge: pkce.challenge, nonce: "n123" }));
  assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
  assert.equal(authUrl.searchParams.get("code_challenge"), pkce.challenge);
});

test("Cordis plugin registration enforces ownerAdmission 403/200", async () => {
  const routes = []; const tools = [];
  applyPlugin({
    inject(deps, fn) {
      if (deps.includes("tools")) fn({ tools: { register: (t) => tools.push(t) } });
      if (deps.includes("webServer")) fn({ connection: { admit: () => ({ peer: { principal: { kind: "owner" } } }) }, webServer: { register: (r) => routes.push(r) } });
    },
  });
  assert.equal(tools.length, 2);
  let status = 0;
  const res = { headersSent: false, writeHead(s) { status = s; }, end() {} };
  await routes[0].handler({ url: "/dsh-pkce-guard/api/state", method: "GET" }, res, { principal: { kind: "guest" } });
  assert.equal(status, 403);
  await routes[0].handler({ url: "/dsh-pkce-guard/api/state", method: "GET" }, res, { principal: { kind: "owner" } });
  assert.equal(status, 200);
});
