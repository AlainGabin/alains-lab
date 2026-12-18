const { DatabaseSync } = require("node:sqlite");
const path = require("node:path");

const db = new DatabaseSync(
    path.join(__dirname, "alains.db")
);

db.exec(`
    CREATE TABLE IF NOT EXISTS employees (
        id INTEGER PRIMARY KEY,
        username TEXT NOT NULL UNIQUE,
        department TEXT NOT NULL,
        role TEXT NOT NULL
    );
`);

console.log("Database initialized successfully");

db.close();
