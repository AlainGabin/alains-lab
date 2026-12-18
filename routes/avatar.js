const express = require("express");
const http = require("node:http");
const https = require("node:https");

const { requireAuth } = require("../middleware/auth");

const router = express.Router();

function fetchUrl(targetUrl) {
    return new Promise((resolve, reject) => {
        const client = targetUrl.startsWith("https:") ? https : http;

        const req = client.get(targetUrl, { timeout: 3000 }, (res) => {
            let body = "";
            res.on("data", (chunk) => { body += chunk; });
            res.on("end", () => resolve({ status: res.statusCode, body }));
        });

        req.on("timeout", () => req.destroy(new Error("Request timed out")));
        req.on("error", reject);
    });
}

// --- VULN 4: SSRF -- "fetch this URL for me" (CWE-918) -----------------
// Real-world precedent: the 2019 Capital One breach. A WAF had an SSRF
// bug that let an attacker make the server issue a request to AWS's
// instance metadata service (http://169.254.169.254/...) and hand back
// temporary IAM credentials, which were then used to pull ~100M
// customers' data from S3.
//
// The feature here ("import an avatar from a URL") is a completely
// reasonable product ask. The bug is that the server fetches whatever
// URL the caller supplies with NO restriction on the destination: no
// scheme allow-list, no DNS/IP check, no block on loopback, link-local,
// or RFC1918 ranges. So instead of fetching an image, a caller can
// point it at:
//   - this lab's own fake internal metadata service (fake-metadata-
//     service.js), which only listens on 127.0.0.1 and is NOT supposed
//     to be reachable from outside the box at all
//   - the real cloud metadata address, 169.254.169.254, if this ran on
//     a cloud VM
//   - any other internal-only service the app server can reach but a
//     browser on the public internet cannot (that's the whole point of
//     SSRF: the REQUEST ORIGINATES FROM THE TRUSTED SERVER, not from
//     the attacker's own IP, so firewall rules that only block external
//     traffic do nothing here).
router.post("/avatar/import", requireAuth, async (req, res) => {
    const { url } = req.body || {};

    if (typeof url !== "string") {
        return res.status(400).json({ error: "url is required" });
    }

    try {
        const result = await fetchUrl(url);
        res.json({
            fetchedFrom: url,
            status: result.status,
            preview: result.body.slice(0, 2000)
        });
    } catch (err) {
        res.status(502).json({ error: "Could not fetch that URL", detail: err.message });
    }
});

module.exports = router;
