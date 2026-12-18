const { DatabaseSync } = require("node:sqlite");
const path = require("node:path");

const db = new DatabaseSync(
    path.join(__dirname, "alains.db")
);

const insert = db.prepare(`
    INSERT INTO employees (username, department, role)
    VALUES (?, ?, ?)
    ON CONFLICT(username) DO NOTHING
`);

insert.run("alice", "Finance", "employee");
insert.run("bob", "IT", "employee");
insert.run("charlie", "HR", "manager");
insert.run("david", "Operations", "employee");
insert.run("admin", "IT", "admin");

console.log("Corporate employees inserted successfully");

db.close();
