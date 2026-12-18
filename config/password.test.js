const assert = require("node:assert/strict");

const {
    hashPassword,
    verifyPassword
} = require("./password");

const password = "DemoPassword123";

const hash1 = hashPassword(password);
const hash2 = hashPassword(password);

assert.notEqual(hash1, hash2);

assert.equal(
    verifyPassword(password, hash1),
    true
);

assert.equal(
    verifyPassword("WrongPassword", hash1),
    false
);

console.log("All password security tests passed");
