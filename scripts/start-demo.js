#!/usr/bin/env node
// One-command launcher: sets up the database on first run, refreshes
// one employee's credentials for the Vuln 1 demo, starts both servers
// (main app + fake internal metadata service) with the TLS keylog
// wired up for Wireshark, and logs everything to evidence/run.log as
// well as the console. Works the same on macOS, Windows, and Linux --
// no shell scripting, just Node.
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");
const EVIDENCE_DIR = path.join(ROOT, "evidence");
const DB_PATH = path.join(ROOT, "database", "alains.db");
const RUN_LOG = path.join(EVIDENCE_DIR, "run.log");
const SETUP_LOG = path.join(EVIDENCE_DIR, "setup.log");
const KEYLOG_PATH = path.join(EVIDENCE_DIR, "tls-keys.log");

const major = Number(process.versions.node.split(".")[0]);
if (major < 22) {
    console.error(
        `\nThis demo needs Node.js 22 or newer (it uses the built-in node:sqlite module).\n` +
        `You have Node ${process.versions.node}. Install a current Node from nodejs.org and try again.\n`
    );
    process.exit(1);
}

fs.mkdirSync(EVIDENCE_DIR, { recursive: true });
const runLogStream = fs.createWriteStream(RUN_LOG, { flags: "a" });

function log(line) {
    process.stdout.write(line);
    runLogStream.write(line);
}

function runNodeScript(scriptPath) {
    const result = spawnSync(process.execPath, [scriptPath], { encoding: "utf8" });
    if (result.stdout) log(result.stdout);
    if (result.stderr) log(result.stderr);
    return result.status === 0;
}

log(`\n==================== ${new Date().toISOString()} ====================\n`);

if (!fs.existsSync(path.join(ROOT, ".env")) && fs.existsSync(path.join(ROOT, ".env.example"))) {
    fs.copyFileSync(path.join(ROOT, ".env.example"), path.join(ROOT, ".env"));
}

if (!fs.existsSync(DB_PATH)) {
    log("No database found -- running first-time setup (init, migrate, seed, credentials)...\n\n");
    const setupOutput = [];
    for (const script of ["init.js", "migrate.js", "seed.js", "credentials.js"]) {
        const result = spawnSync(process.execPath, [path.join(ROOT, "database", script)], { encoding: "utf8" });
        if (result.stdout) { log(result.stdout); setupOutput.push(result.stdout); }
        if (result.stderr) log(result.stderr);
        if (result.status !== 0) {
            log(`\n${script} failed -- stopping.\n`);
            process.exit(1);
        }
    }
    fs.appendFileSync(SETUP_LOG, setupOutput.join(""));
    log("\nFirst-time setup complete. The plaintext passwords printed above are Vuln 1 itself,\n");
    log(`and are also saved in ${path.relative(ROOT, SETUP_LOG)}\n\n`);
} else {
    log("Existing database found -- skipping first-time setup.\n");
    log("Refreshing bob's credentials fresh for the Vuln 1 (plaintext log) demo...\n");
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(DB_PATH);
    db.exec(`UPDATE employees SET password_hash = NULL WHERE username = 'bob'`);
    db.close();
    const result = spawnSync(process.execPath, [path.join(ROOT, "database", "credentials.js")], { encoding: "utf8" });
    if (result.stdout) { log(result.stdout); fs.appendFileSync(SETUP_LOG, result.stdout); }
    if (result.stderr) log(result.stderr);
    log(`(fresh plaintext password for bob appended to ${path.relative(ROOT, SETUP_LOG)})\n\n`);
}

// Fresh TLS keylog file every run, so Wireshark only ever sees this session's keys.
fs.writeFileSync(KEYLOG_PATH, "");

const metadataProc = spawn(process.execPath, [path.join(ROOT, "fake-metadata-service.js")], {
    cwd: ROOT,
    env: process.env
});
const serverProc = spawn(process.execPath, [path.join(ROOT, "server.js")], {
    cwd: ROOT,
    env: Object.assign({}, process.env, { SSLKEYLOGFILE: KEYLOG_PATH })
});

function pipe(proc, label) {
    proc.stdout.on("data", (d) => log(`[${label}] ${d}`));
    proc.stderr.on("data", (d) => log(`[${label}] ${d}`));
    proc.on("exit", (code) => log(`[${label}] exited with code ${code}\n`));
}
pipe(metadataProc, "metadata");
pipe(serverProc, "server ");

let shuttingDown = false;
function shutdown() {
    if (shuttingDown) return;
    shuttingDown = true;
    log("\nShutting down...\n");
    metadataProc.kill();
    serverProc.kill();
    setTimeout(() => process.exit(0), 300);
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);

setTimeout(() => {
    log("\n================================================================\n");
    log("Open in your browser:\n");
    log("  https://127.0.0.1:3443/\n\n");
    log("Wireshark: Preferences -> Protocols -> TLS -> \"(Pre)-Master-Secret log filename\" ->\n");
    log(`  ${KEYLOG_PATH}\n\n`);
    log("Capture on loopback (lo0 / Npcap Loopback Adapter), filter: tcp.port == 3443\n\n");
    log("Press Ctrl+C here to stop both servers.\n");
    log("================================================================\n\n");
}, 1200);
