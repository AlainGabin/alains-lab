# Watching your own HTTPS traffic with Wireshark

## Why you can't just "sniff HTTPS" with the server's private key

Older guides say "load the server's private key into Wireshark and you
can decrypt the capture." That only worked with old-style **RSA key
exchange**, which was removed from mainstream use years ago. Modern
TLS (1.2 with ECDHE, and all of TLS 1.3 — which is what this lab's
certs negotiate) uses **ephemeral** key exchange: a fresh key is
derived for every single connection and never written down anywhere,
specifically so that even someone holding the server's permanent
private key can't retroactively decrypt a captured session. That
property is called **forward secrecy**, and it's a feature, not a bug
— it's also why a leaked private key years later doesn't let anyone
decrypt your old traffic.

## The real technique: `SSLKEYLOGFILE`

Browsers and Node.js both support an environment variable,
`SSLKEYLOGFILE`. When it's set to a file path, the TLS stack appends
the per-session secrets to that file **as each connection is
negotiated** — a legitimate escape hatch built for exactly this kind
of debugging, used daily by browser engineers and pentesters. Wireshark
can be pointed at that file and will then decrypt the capture live.
This does *not* weaken anything for anyone else: the file only ever
exists on the machine that set the environment variable, and only
covers connections made by that one process.

## Steps

1. **Start the server with key logging on** (already wired into
   `server.js` — it just checks for the env var):
   ```bash
   mkdir -p evidence
   SSLKEYLOGFILE=./evidence/tls-keys.log npm start
   ```
2. **Point Wireshark at the key log file**, before you start capturing:
   Wireshark → Preferences → Protocols → TLS → "(Pre)-Master-Secret
   log filename" → browse to `evidence/tls-keys.log`.
3. **Start a capture** on the loopback interface (`lo0` on macOS,
   `lo` on Linux, "Npcap Loopback Adapter" on Windows) — traffic to
   `127.0.0.1` never leaves the loopback interface, so that's the one
   you need, not your Wi‑Fi/Ethernet adapter.
4. **Filter** on `tcp.port == 3443` to cut the noise.
5. Run `curl`/the demo script against the server. Watch the
   `Application Data` TLS records: with the key log file in place,
   Wireshark decrypts them inline and you can follow the HTTP request
   and response right there — headers, JSON body, the bearer token,
   all of it.
6. Try it again **without** a valid keylog file (rename it, or unset
   the env var) to see the same capture come back as opaque
   `Application Data` you cannot read — that contrast is the whole
   point for the demo: TLS is doing its job, decryption only works
   because *you* hold a secret that was deliberately exported for
   debugging.

## What to actually point out live, in under a minute

- The bearer token issued at `/api/login` is visible once decrypted —
  which is exactly why it's sent over HTTPS and not logged anywhere
  server-side (contrast with Vuln 1, where a *different* secret — the
  initial password — gets logged in plaintext regardless of
  transport).
- The JSON body of the mass-assignment PATCH (`{"role":"admin"}`) is
  visible in the decrypted stream — a WAF or proxy doing TLS
  inspection would see this plainly; without `SSLKEYLOGFILE` an
  on-path observer sees only encrypted bytes.

## For future ethical-hacking work: a repeatable process, not a trick

1. **Scope and get authorization first.** Only test systems you own or
   have explicit written permission to test (this is what separates
   "penetration testing" from a crime). This lab, or a deliberately
   vulnerable target like OWASP Juice Shop/DVWA, is the right
   sandbox.
2. **Recon** — map what's actually there before attacking anything:
   `nmap` for open ports/services (there's a sample scan in
   `evidence/nmap-reconnaissance.txt`), reading the app's own responses
   and headers, checking for exposed `.env`/`.git`, directory listing,
   etc.
3. **Read the code/config if you have it** (whitebox) or infer behavior
   from responses if you don't (blackbox) — most real findings (like
   all five here) come from reading actual logic, not from
   automated scanners alone.
4. **Form a hypothesis, then test the smallest thing that confirms or
   denies it** (e.g., "does this endpoint check who's asking?" → send
   one request with no token, read the status code — don't jump
   straight to writing exploit code).
5. **Chain findings** — individually "logs a password" and "no rate
   limit on login" might each be low severity; together with a way to
   read the log file, they're a credential-harvesting pipeline. SSRF +
   an internal metadata service is the same pattern: two small flaws
   compound into one serious one.
6. **Write it up with: reproduction steps, impact, and a fix** — a
   finding nobody can reproduce or fix doesn't help anyone. Every vuln
   in this repo has its fix written out in the corresponding file's
   comments and in `README.md`.
7. **Verify the fix**, don't just assume it — re-run the same exploit
   request against the patched version and confirm it's actually
   blocked (this is exactly what the original coercion demo's
   `server-fixed.js`/`test.sh` approach was doing).
