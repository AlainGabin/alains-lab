const crypto = require("node:crypto");

// This part is done correctly on purpose: random per-password salt,
// scrypt (deliberately slow/memory-hard), and a timing-safe comparison.
// The point of this lab is that good crypto doesn't save you if the
// secrets never make it to scrypt safely in the first place — see
// database/credentials.js and config/jwt.js.

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString("hex");

    const hash = crypto.scryptSync(
        password,
        salt,
        64
    ).toString("hex");

    return `${salt}:${hash}`;
}

function verifyPassword(password, storedPassword) {
    const [salt, hash] = storedPassword.split(":");

    const storedHash = Buffer.from(hash, "hex");

    const suppliedHash = crypto.scryptSync(
        password,
        salt,
        64
    );

    if (storedHash.length !== suppliedHash.length) {
        return false;
    }

    return crypto.timingSafeEqual(
        storedHash,
        suppliedHash
    );
}

module.exports = {
    hashPassword,
    verifyPassword
};
