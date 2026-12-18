const express = require("express");
const jwt = require("jsonwebtoken");

const db = require("../database/connection");
const { verifyPassword } = require("../config/password");
const { JWT_SECRET } = require("../config/jwt");

const router = express.Router();

router.post("/login", (req, res) => {
    const { username, password } = req.body || {};

    if (typeof username !== "string" || typeof password !== "string") {
        return res.status(400).json({ error: "username and password required" });
    }

    const employee = db.prepare(`
        SELECT id, username, role, password_hash
        FROM employees
        WHERE username = ?
    `).get(username);

    if (!employee || !employee.password_hash) {
        return res.status(401).json({ error: "Invalid credentials" });
    }

    const ok = verifyPassword(password, employee.password_hash);

    if (!ok) {
        return res.status(401).json({ error: "Invalid credentials" });
    }

    // Signed with the hardcoded secret in config/jwt.js -- see Vuln 3.
    const token = jwt.sign(
        { id: employee.id, username: employee.username, role: employee.role },
        JWT_SECRET,
        { expiresIn: "1h" }
    );

    res.json({ token });
});

module.exports = router;
