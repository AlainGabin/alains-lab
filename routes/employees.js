const express = require("express");

const db = require("../database/connection");
const canAccessEmployee = require("../authorization");
const { requireAuth } = require("../middleware/auth");

const router = express.Router();

router.get("/employees/:id", requireAuth, (req, res) => {
    const employeeId = Number(req.params.id);

    if (!Number.isSafeInteger(employeeId) || employeeId <= 0) {
        return res.status(400).json({ error: "Invalid employee ID" });
    }

    if (!canAccessEmployee(req.user, employeeId)) {
        return res.status(403).json({ error: "Access denied" });
    }

    const employee = db.prepare(`
        SELECT id, username, department, role
        FROM employees
        WHERE id = ?
    `).get(employeeId);

    if (!employee) {
        return res.status(404).json({ error: "Employee not found" });
    }

    res.json(employee);
});

module.exports = router;
