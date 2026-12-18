const { DatabaseSync } = require("node:sqlite");
const crypto = require("node:crypto");
const path = require("node:path");

const { hashPassword } = require("../config/password");

const db = new DatabaseSync(
    path.join(__dirname, "alains.db")
);

const employees = db.prepare(`
    SELECT id, username
    FROM employees
    WHERE password_hash IS NULL
`).all();

const update = db.prepare(`
    UPDATE employees
    SET password_hash = ?
    WHERE id = ?
`);

// --- VULN 1: Plaintext secret in logs (CWE-532) -------------------------
// The hashing above (scrypt + random salt) is done right. The bug is
// this next line: the freshly generated PLAINTEXT password is printed
// to stdout. Anywhere this script's output is captured -- `npm run init
// >> setup.log`, a CI job, pm2/systemd/docker logs, terminal scrollback
// -- that plaintext password sits there in the clear, independent of
// how strong the hash is. See README.md "Vuln 1" for the exploit chain
// and the fix.
for (const employee of employees) {
    const password = crypto.randomBytes(18).toString("base64url");

    const hash = hashPassword(password);

    update.run(hash, employee.id);

    console.log(employee.username, password); // <-- CWE-532
}

console.log("Credential generation completed");

db.close();
