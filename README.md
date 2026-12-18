# dsh-pkce-guard

Zero-token OAuth 2.1 & OIDC PKCE auditor: flags implicit URL tokens, missing or plain PKCE code_challenge, missing OAuth state CSRF checks, loose redirect_uri prefix/substring matches, and unverified base64-split ID token payloads, plus a S256 PKCE + HMAC state flow generator.

Built for **DeepSeek Harness (`dsh`)**: zero npm dependencies, zero LLM tokens, owner-only API routes.

## Agent tools

- `pkce_guard_scan`: Scan JS/TS and Python auth handlers for implicit URL tokens, missing/plain PKCE, missing state CSRF verification, loose redirect_uri matching, and unverified ID token splits.
- `pkce_guard_generate_flow`: Generate zero-dep S256 PKCE, timing-safe HMAC state, and strict redirect_uri helpers from 'issuer=https://auth.example.com clientId=web-client redirectUri=https://app.example.com/oauth/callback'.

## Develop

```bash
npm run check
```

## License

MIT
