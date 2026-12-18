# Alains-lab: a deliberately vulnerable Express app

A small HTTPS employee-directory API, built to carry five real,
demonstrable vulnerabilities for a security-course presentation. Every
vulnerability here is a real-world senior-engineer-level mistake, not
a toy CTF trick — each is paired with an actual breach or CVE it
mirrors.

**Do not deploy this anywhere but localhost. Do not reuse any of
these patterns in real code.**

## Quick start

```bash
npm install
npm run init      # creates + seeds the DB, generates & PRINTS passwords (see Vuln 1)
npm start          # main API on https://127.0.0.1:3443
npm run metadata   # in a second terminal: fake internal service on 127.0.0.1:7777
```

Then either run `./demo.sh` (set `ALICE_PASSWORD` to whatever `npm run
init` printed for alice), or walk the `curl` commands below by hand.

Seeded accounts: `alice` (employee, Finance), `bob` (employee, IT),
`charlie` (manager, HR), `david` (employee, Operations), `admin`
(admin, IT). All passwords are random, printed once by `npm run init`.

## The five findings

### Vuln 1 — Plaintext credentials in logs (CWE-532)
**File:** `database/credentials.js`
**Mirrors:** generic, extremely common finding in CI/log-aggregation
setups.
The password *hashing* (`config/password.js`) is done correctly —
per-password random salt, `scrypt`, timing-safe comparison. The bug is
one `console.log` line that prints the freshly generated **plaintext**
password right next to the username. The strength of the hash
downstream is irrelevant if the plaintext leaks earlier in the
pipeline — anywhere this script's stdout is captured (`>> setup.log`,
a CI job's console output, `pm2`/`systemd`/Docker logs, even terminal
scrollback) is a copy of every employee's initial password, in the
clear, "at rest" somewhere you don't control retention for.
**Fix:** never print secrets to a stream you don't control; write to a
single `0600` file outside any log-rotation path and delete it after
distribution, or better, force a password-reset-on-first-login flow so
no real password is ever transmitted at all.

### Vuln 2 — Mass assignment → privilege escalation (CWE-915)
**File:** `routes/profile.js`
**Mirrors:** the 2012 GitHub incident — Egor Homakov added his own SSH
key to Rails' own repository because a controller mass-assigned
`params` onto a model with no allow-list.
`PATCH /api/profile` is meant to let an employee update their
department. The implementation merges the *entire* request body onto
the DB row (`{ ...employee, ...req.body }`) with no allow-list, so
sending `{"role":"admin"}` silently promotes the caller. There's no
UI field for "role" anywhere — but the server never checks which keys
it was asked to write.
**Fix:** allow-list the exact fields the feature needs
(`{ department: req.body.department }`), never spread/assign a raw
request body onto a persisted model.

### Vuln 3 — Hardcoded JWT signing secret (CWE-798)
**File:** `config/jwt.js`
**Mirrors:** the most common real-world JWT finding today. (The older
"send an RS256 token as HS256, signed with the public key" trick is
largely closed off in modern `jsonwebtoken` — it checks key shape
against algorithm family now. What still shows up constantly in audits
is simply: a short secret, committed to source.)
Anyone who ever sees this file — a leaked repo, a public mirror, a
decompiled build, a disgruntled ex-contributor — can mint a token for
**any user, including admin**, with zero interaction with the login
endpoint, the password hashes, or the database.
**Fix:** `JWT_SECRET` from `crypto.randomBytes(48).toString("hex")`,
stored only in a secret manager/environment, rotated periodically,
never committed.

### Vuln 4 — SSRF via "fetch this URL for me" (CWE-918)
**Files:** `routes/avatar.js`, `fake-metadata-service.js`
**Mirrors:** the 2019 Capital One breach — a WAF's SSRF bug let an
attacker make the server request AWS's instance metadata service
(`169.254.169.254`) and hand back temporary IAM credentials, which
were then used to pull ~100M customers' records from S3.
The "import an avatar from a URL" feature fetches **whatever URL the
caller supplies**, with no restriction on destination — no scheme
allow-list, no check against loopback/link-local/private ranges. The
request originates from the trusted server, so it can reach things a
caller on the public internet never could: here, a fake internal
metadata service bound only to `127.0.0.1`.
**Fix:** resolve the hostname first and reject loopback/link-local/
private ranges (`127.0.0.0/8`, `169.254.0.0/16`, `10.0.0.0/8`,
`172.16.0.0/12`, `192.168.0.0/16`) *and* re-check the IP actually
connected to (to defeat DNS rebinding) — or better, don't let the
server fetch arbitrary user-supplied URLs at all; use a signed
allow-list of destinations or do the fetch client-side.

### Vuln 5 — Prototype pollution (CWE-1321)
**File:** `routes/settings.js`
**Mirrors:** the Kibana RCE (CVE-2019-7609) and a long list of
npm-package CVEs (`lodash` `merge`/`defaultsDeep`, `deep-extend`,
`hoek`) — all the same root cause: a recursive merge/clone utility
with no guard on `__proto__`/`constructor`/`prototype` keys.
`PATCH /api/settings` deep-merges the request body into a settings
object. Assigning through a key literally named `__proto__` doesn't
create an own property — JS specially walks the prototype chain — so
`{"__proto__":{"isAdmin":true}}` mutates `Object.prototype` itself,
process-wide, for every plain object that exists or will ever be
created, until restart.
**Fix:** reject/skip `__proto__`, `constructor`, and `prototype` keys
in any recursive merge (or use `Object.create(null)` / `structuredClone`
/ a vetted library version that already patches this).

## What's *not* a bug here (worth saying out loud in the demo)

An earlier version of this lab had the `/api/employees/:id` handler
look up a hardcoded "simulated identity" instead of reading the real
caller from the request — every request was treated as alice, no
matter who sent it or with what credentials. That's fixed now:
`middleware/auth.js` requires and verifies a real bearer token, and
`req.user` always reflects who actually authenticated. It's included
here as a lesson in itself: a correct-looking authorization check
(`canAccessEmployee`) is worthless if the identity feeding it isn't
real — the access-control logic was *right*, the plumbing in front of
it wasn't.

## Decrypting your own traffic (optional, for the live demo)

See `WIRESHARK.md` — `SSLKEYLOGFILE` + Wireshark, and why the old
"just load the private key" advice stopped working after TLS added
forward secrecy.

## Project layout

```
config/       password hashing (correct) + JWT secret (Vuln 3)
database/     sqlite init/migrate/seed + credential generation (Vuln 1)
middleware/   real bearer-token auth
routes/       login, employees (fixed authn), profile (Vuln 2),
              avatar (Vuln 4), settings (Vuln 5)
certificates/ self-signed localhost TLS cert (regenerate if missing:
              see package.json comments / openssl command below)
evidence/     nmap scan + earlier HTTP transcripts from the original
              investigation that led here
demo.sh       scripted walkthrough of all 5 findings
WIRESHARK.md  SSLKEYLOGFILE + Wireshark walkthrough + ethical-hacking process
```

If `certificates/*.pem` are missing (they're gitignored on purpose —
never commit real or even demo private keys):
```bash
openssl req -x509 -newkey rsa:2048 -keyout certificates/localhost-key.pem \
  -out certificates/localhost-cert.pem -days 365 -nodes -subj "/CN=localhost" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"
```
