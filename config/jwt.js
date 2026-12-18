// --- VULN 3: Hardcoded JWT signing secret (CWE-798) --------------------
//
// This is the single most common real-world JWT finding today (the
// RS256-vs-HS256 "algorithm confusion" trick from a few years ago is
// mostly patched in modern libraries — jsonwebtoken 9.x checks the key
// shape against the algorithm family). What still shows up constantly
// in audits is simpler: a short, guessable, hardcoded secret shipped
// in source control.
//
// Anyone who reads this file (a leaked repo, a public GitHub mirror,
// a disgruntled former contractor, a decompiled build) can mint a
// token for ANY user, including an admin, without ever touching a
// password. There is no password check, no database, no server --
// just this string and a JS object.
//
// Real-world precedent: countless CVEs and bug-bounty reports boil
// down to exactly this ("hardcoded JWT secret" / "weak JWT secret
// allows token forgery") because teams generate a secret once during
// a tutorial and never rotate it out of source.
//
// THE FIX (shown in the README/slides, not applied here on purpose):
//   - load from process.env.JWT_SECRET, generated with
//     crypto.randomBytes(48).toString("hex") and stored only in a
//     secret manager / environment, never in source control
//   - rotate it, and give tokens a short expiry (we already set one
//     below, which only limits the *window*, not the forgery)
const JWT_SECRET = "alains-lab-super-secret-2024";

module.exports = { JWT_SECRET };
