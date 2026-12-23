# node-jwt-hardening

Express middleware enforcing strict `RS256` JWT verification to mitigate algorithm confusion attacks and missing claim checks in Node.js APIs.

## Problem Addressed

Passing a public key directly into `jsonwebtoken.verify()` without restricting the `algorithms` option allows an attacker to re-sign a modified token using symmetric `HS256` with the public key string as the HMAC secret. Omitting `issuer` and `audience` checks also permits tokens issued for one service to be replayed against another.

## How Verification Is Hardened

The middleware restricts verification exclusively to `RS256`, rejecting `HS256` downgrades and `none` headers before inspecting payload claims. It enforces exact `issuer` (`iss`) and `audience` (`aud`) matches alongside a tight 5-second clock tolerance.

Rather than relying on brittle string prefixes, bearer tokens are extracted via `/^Bearer\s+(\S+)$/i` per RFC 7235. On failure, the middleware returns a uniform `401` status with distinct `TOKEN_EXPIRED` and `TOKEN_INVALID` codes so frontend interceptors can trigger silent token refreshes cleanly.

## Setup & Usage

```bash
git clone https://github.com/Commander7X-404/node-jwt-hardening.git

cd node-jwt-hardening
npm install
```

Attach the middleware to protected Express routes:

```javascript
const express = require("express");
const fs = require("fs");
const { createJwtVerifier } = require("./src/middleware/verifyJwt");

const app = express();
const publicKey = fs.readFileSync("./keys/public.pem");

const requireAuth = createJwtVerifier({
  publicKey,
  issuer: "https://auth.internal",
  audience: "api.internal"
});

app.get("/api/profile", requireAuth, (req, res) => {
  res.json({ user: req.user });
});
```

## Running Tests

Uses Node's built-in test runner and `node:crypto` to generate an ephemeral 2048-bit RSA key pair in memory—no external test dependencies required:

```bash
npm test
```

## Scope & Limitations

This middleware handles access token verification on the resource server. In production deployments, pair short-lived access tokens (5–15 minutes) with `HttpOnly`, `SameSite=Strict` refresh cookies and server-side token revocation.
