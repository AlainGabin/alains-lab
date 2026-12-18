const express = require("express");

const db = require("../database/connection");
const { requireAuth } = require("../middleware/auth");

const router = express.Router();

// --- VULN 2: Mass assignment / over-posting -> privilege escalation ----
// (CWE-915). Real-world precedent: the 2012 GitHub incident, where
// Egor Homakov demonstrated that Rails' own repo could be modified by
// anyone because a controller did a blanket mass-assign from
// user-controlled params instead of an allow-list, letting him add
// his SSH key as a collaborator.
//
// A product manager asked for "let employees update their own
// profile" -- department, display preferences, whatever. The
// implementation below takes that literally: it merges the ENTIRE
// request body onto the employee row with no allow-list, so sending
// {"role": "admin"} silently promotes the caller to admin. There is
// no explicit "role" field in the UI anywhere -- but the server never
// checks which fields it's being asked to write, so nothing stops a
// raw HTTP client from sending it anyway.
router.patch("/profile", requireAuth, (req, res) => {
    const employee = db.prepare(`
        SELECT id, username, department, role
        FROM employees
        WHERE id = ?
    `).get(req.user.id);

    if (!employee) {
        return res.status(404).json({ error: "Employee not found" });
    }

    // THE BUG: every key the caller sends overwrites the matching
    // column, including "role" and "id". A correct version would
    // allow-list just ["department"] (the only field the feature
    // actually needs) and ignore everything else.
    const updated = { ...employee, ...req.body };

    db.prepare(`
        UPDATE employees
        SET department = ?, role = ?
        WHERE id = ?
    `).run(updated.department, updated.role, employee.id);

    res.json({
        id: employee.id,
        username: employee.username,
        department: updated.department,
        role: updated.role
    });
});

module.exports = router;
