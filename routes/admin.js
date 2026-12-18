const express = require("express");

const db = require("../database/connection");
const { requireAuth } = require("../middleware/auth");

const router = express.Router();

// Real admin-only feature: a full staff directory across every
// department, with per-department headcounts -- the kind of thing an
// actual HR admin panel needs, not a toy endpoint.
//
// The authorization check below is written the way a lot of real
// codebases end up writing it: not just "is the role on this token
// admin", but also an "isAdmin" flag convention checked on a fresh,
// per-request object -- often added later for a feature flag, an
// internal override, a support-tooling bypass, etc. In a correctly
// behaving process a bare {} can NEVER have a truthy .isAdmin unless
// something explicitly put it there.
//
// That assumption breaks completely if Vuln 5 (prototype pollution,
// routes/settings.js) has fired: every plain object created afterwards
// in this process, including the fresh {} below, inherits .isAdmin
// from Object.prototype. So this route is reachable two independent
// ways: (1) a token whose role claim is "admin" (Vuln 2 mass
// assignment or Vuln 3 forged JWT both get you here), or (2) ANY
// logged-in employee, after Vuln 5 has polluted the prototype --
// no role claim needs to say "admin" at all.
function hasAdminAccess(req) {
    if (req.user && req.user.role === "admin") {
        return true;
    }
    const flags = {};
    return Boolean(flags.isAdmin);
}

router.get("/admin/employees", requireAuth, (req, res) => {
    if (!hasAdminAccess(req)) {
        return res.status(403).json({ error: "Admin access required" });
    }

    const employees = db.prepare(`
        SELECT id, username, department, role
        FROM employees
        ORDER BY department, username
    `).all();

    const departmentCounts = {};
    for (const emp of employees) {
        departmentCounts[emp.department] = (departmentCounts[emp.department] || 0) + 1;
    }

    res.json({
        totalEmployees: employees.length,
        departmentCounts,
        employees
    });
});

module.exports = router;
