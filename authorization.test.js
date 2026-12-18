const assert = require("node:assert/strict");
const canAccessEmployee = require("./authorization");

const alice= {
    id: 1,
    role: "employee"
};

const admin ={
    id: 5,
    role: "admin"

};

assert.equal(canAccessEmployee(alice,1), true);
assert.equal(canAccessEmployee(alice,2), false);
assert.equal(canAccessEmployee(admin,2), true);
assert.equal(canAccessEmployee(null,1), false);


console.log("all authorization tests passed");
