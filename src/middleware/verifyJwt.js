const jwt = require("jsonwebtoken");

/**
 * Creates an Express middleware enforcing strict RS256 JWT verification.
 * Mitigates algorithm confusion (RS256 -> HS256 or 'none') and missing claim checks.
 *
 * @param {Object} options
 * @param {string|Buffer} options.publicKey - PEM-encoded RSA public key
 * @param {string} options.issuer - Expected token issuer (iss)
 * @param {string} options.audience - Expected token audience (aud)
 */
function createJwtVerifier({ publicKey, issuer, audience }) {
  if (!publicKey || !issuer || !audience) {
    throw new Error("publicKey, issuer, and audience are required for JWT verification.");
  }

  return function verifyJwtMiddleware(req, res, next) {
    const authHeader = req.headers.authorization;
    if (!authHeader) {
      return res.status(401).json({ error: "Authorization header required." });
    }

    const match = authHeader.match(/^Bearer\s+(\S+)$/i);
    if (!match) {
      return res.status(401).json({ error: "Invalid Authorization scheme." });
    }

    const token = match[1];

    try {
      const decoded = jwt.verify(token, publicKey, {
        algorithms: ["RS256"],
        issuer,
        audience,
        clockTolerance: 5
      });

      req.user = decoded;
      return next();
    } catch (err) {
      const code = err.name === "TokenExpiredError" ? "TOKEN_EXPIRED" : "TOKEN_INVALID";
      return res.status(401).json({ error: "Authentication failed.", code });
    }
  };
}

module.exports = { createJwtVerifier };
