const express = require("express");

const { requireAuth } = require("../middleware/auth");

const router = express.Router();

// A per-request settings object that other parts of a real app would
// read from, e.g. `if (settings.betaFeatures) { ... }`. Fresh object
// literal each time a route handler runs -- in a correct program this
// can NEVER have a truthy "isAdmin" unless something explicitly put it
// there.
function getDefaultSettings() {
    return {
        theme: "light",
        notifications: true
    };
}

// A hand-rolled recursive merge, the kind almost every app ends up
// writing once for "update these nested preferences." It looks
// completely innocent.
function deepMerge(target, source) {
    for (const key of Object.keys(source)) {
        if (
            source[key] &&
            typeof source[key] === "object" &&
            !Array.isArray(source[key])
        ) {
            if (!target[key] || typeof target[key] !== "object") {
                target[key] = {};
            }
            deepMerge(target[key], source[key]);
        } else {
            target[key] = source[key]; // <-- no __proto__/constructor guard
        }
    }
    return target;
}

// --- VULN 5: Prototype pollution (CWE-1321) -----------------------------
// Real-world precedent: this exact pattern -- a recursive merge/clone
// utility with no guard on `__proto__`, `constructor`, or `prototype`
// keys -- is the root cause behind the Kibana RCE (CVE-2019-7609) and
// a long list of npm packages (lodash's old `merge`/`defaultsDeep`,
// `deep-extend`, `hoek`, etc.) that all got CVEs for the same bug.
//
// `source[key] = ...` with key = "__proto__" doesn't create an own
// property called "__proto__": JS treats that assignment specially
// and walks the prototype chain, so `target.__proto__.polluted = true`
// mutates Object.prototype itself -- every plain object in this
// running process, including ones that already existed and ones that
// don't exist yet, now inherits `.polluted`.
router.patch("/settings", requireAuth, (req, res) => {
    const settings = deepMerge(getDefaultSettings(), req.body || {});
    res.json({ settings });
});

// Proof target: a route that does nothing with user input at all --
// just builds a brand-new empty settings object the normal way and
// reports whether it's "isAdmin". Before pollution this is always
// false. After a successful attack against /api/settings, it flips
// to true for every request in this process, forever (until restart),
// because the lookup is now resolving through the polluted
// Object.prototype.
router.get("/settings/whoami-unrelated", (req, res) => {
    const freshObject = {};
    res.json({
        note: "this object was never touched by user input",
        isAdminLeakedFromPrototype: Boolean(freshObject.isAdmin)
    });
});

module.exports = router;
