const { DatabaseSync } = require("node:sqlite");
const path = require("node:path");

const db = new DatabaseSync(
    path.join(__dirname, "alains.db")
);

const columns = db.prepare(`
    PRAGMA table_info(employees)
`).all();

const exists = columns.some(
    column => column.name === "password_hash"
);

if (!exists) {
    db.exec(`
        ALTER TABLE employees
        ADD COLUMN password_hash TEXT
    `);

    console.log("Password column added successfully");
} else {
    console.log("Password column already exists");
}

db.close();
