const test = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const jwt = require("jsonwebtoken");
const { createJwtVerifier } = require("../src/middleware/verifyJwt");

const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" }
});

const ISSUER = "https://auth.internal";
const AUDIENCE = "api.internal";

function mockRes() {
  return {
    statusCode: 200,
    body: null,
    status(code) {
      this.statusCode = code;
      return this;
    },
    json(data) {
      this.body = data;
      return this;
    }
  };
}

test("validates RS256 token", () => {
  const verify = createJwtVerifier({ publicKey, issuer: ISSUER, audience: AUDIENCE });
  const token = jwt.sign({ sub: "user_42" }, privateKey, {
    algorithm: "RS256",
    issuer: ISSUER,
    audience: AUDIENCE,
    expiresIn: "5m"
  });

  const req = { headers: { authorization: `Bearer ${token}` } };
  const res = mockRes();
  let passed = false;

  verify(req, res, () => { passed = true; });

  assert.equal(passed, true);
  assert.equal(req.user.sub, "user_42");
});

test("rejects HS256 algorithm confusion", () => {
  const verify = createJwtVerifier({ publicKey, issuer: ISSUER, audience: AUDIENCE });
  const forged = jwt.sign({ sub: "user_42", role: "admin" }, publicKey, {
    algorithm: "HS256",
    issuer: ISSUER,
    audience: AUDIENCE
  });

  const req = { headers: { authorization: `Bearer ${forged}` } };
  const res = mockRes();
  let passed = false;

  verify(req, res, () => { passed = true; });

  assert.equal(passed, false);
  assert.equal(res.statusCode, 401);
  assert.equal(res.body.code, "TOKEN_INVALID");
});

test("rejects expired token", () => {
  const verify = createJwtVerifier({ publicKey, issuer: ISSUER, audience: AUDIENCE });
  const expired = jwt.sign({ sub: "user_42" }, privateKey, {
    algorithm: "RS256",
    issuer: ISSUER,
    audience: AUDIENCE,
    expiresIn: "-10s"
  });

  const req = { headers: { authorization: `Bearer ${expired}` } };
  const res = mockRes();

  verify(req, res, () => {});

  assert.equal(res.statusCode, 401);
  assert.equal(res.body.code, "TOKEN_EXPIRED");
});
