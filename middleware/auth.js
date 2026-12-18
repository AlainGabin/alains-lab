const jwt = require("jsonwebtoken");
const { JWT_SECRET } = require("../config/jwt");

// Real authentication: the previous build of this lab had a line that
// read "Simulated identity for our local laboratory" and just looked
// up Alice unconditionally, no matter who (or whether anyone) called
// the endpoint. That's gone now -- req.user is derived from a real,
// signed bearer token, and requireAuth below actually rejects requests
// that don't have one.
//
// This is also exactly the trust boundary that Vuln 3 (hardcoded
// JWT_SECRET) breaks: whoever has that string can forge a token that
// passes this middleware as anyone, without ever calling /api/login.
function requireAuth(req, res, next) {
    const header = req.headers.authorization || "";
    const [scheme, token] = header.split(" ");

    if (scheme !== "Bearer" || !token) {
        return res.status(401).json({ error: "Missing bearer token" });
    }

    try {
        const payload = jwt.verify(token, JWT_SECRET);
        req.user = {
            id: payload.id,
            username: payload.username,
            role: payload.role
        };
        next();
    } catch (err) {
        return res.status(401).json({ error: "Invalid or expired token" });
    }
}

module.exports = { requireAuth };
