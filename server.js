const express = require("express");
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");

const db = require("./database/connection");

const loginRoutes = require("./routes/login");
const employeeRoutes = require("./routes/employees");
const profileRoutes = require("./routes/profile");
const avatarRoutes = require("./routes/avatar");
const settingsRoutes = require("./routes/settings");
const adminRoutes = require("./routes/admin");

const app = express();

const result = db.prepare(`
    SELECT COUNT (*) AS total FROM employees
    `).get();
console.log("Employee records:", result.total);

const HOST = process.env.HOST || "127.0.0.1";
const PORT = Number(process.env.PORT) || 3443;

app.disable("x-powered-by");
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const tlsOptions = {
    key: fs.readFileSync(path.join(__dirname, "certificates", "localhost-key.pem")),
    cert: fs.readFileSync(path.join(__dirname, "certificates", "localhost-cert.pem")),
    minVersion: "TLSv1.2"
};

app.get("/", (req, res) => {
    res.json({
        application: process.env.APP_NAME || "Alains-lab",
        status: "online",
        protocol: req.protocol,
        data: "here is your data"
    });
});

app.use("/api", loginRoutes);
app.use("/api", employeeRoutes);
app.use("/api", profileRoutes);
app.use("/api", avatarRoutes);
app.use("/api", settingsRoutes);
app.use("/api", adminRoutes);

const server = https.createServer(tlsOptions, app);

if (process.env.SSLKEYLOGFILE) {
    const keylogStream = fs.createWriteStream(process.env.SSLKEYLOGFILE, { flags: "a" });
    server.on("keylog", (line) => keylogStream.write(line));
}


server.listen(PORT, HOST, () => {
    console.log("Alains-lab is online");
    console.log(`https://${HOST}:${PORT}`);
    console.log("");
    console.log("Remember to also run: npm run metadata   (for the SSRF demo)");
    if (process.env.SSLKEYLOGFILE) {
        console.log(`TLS key log active -> ${process.env.SSLKEYLOGFILE} (open this in Wireshark's TLS preferences)`);
    } else {
        console.log("Tip: run with SSLKEYLOGFILE=./evidence/tls-keys.log npm start to let Wireshark decrypt the capture.");
    }
});
