// A stand-in for "a service the app server can reach but the public
// internet can't" -- an internal admin panel, a cloud metadata
// endpoint, another microservice with no auth because "it's internal,
// only our own services call it." Binds to 127.0.0.1 ONLY: nothing
// outside this machine can ever reach it directly. The only way in is
// through the main app's SSRF bug (routes/avatar.js), exactly the way
// Capital One's attacker reached AWS's real 169.254.169.254.
const http = require("node:http");
const crypto = require("node:crypto");

const PORT = 7777;

// ---------------------------------------------------------------------
// Synthetic customer dataset, generated once at startup.
// Every value here is fabricated -- no real person's data appears
// anywhere in this file or in the generated output. The shape and
// volume exist to make the "then pulled ~100M customers' data from S3"
// part of the Capital One parallel land as more than a one-line claim.
// ---------------------------------------------------------------------
const FIRST_NAMES = ["James","Mary","Robert","Patricia","John","Jennifer","Michael","Linda","William","Elizabeth","David","Barbara","Richard","Susan","Joseph","Jessica","Thomas","Sarah","Charles","Karen","Christopher","Nancy","Daniel","Lisa","Matthew","Margaret","Anthony","Betty","Mark","Sandra","Donald","Ashley","Steven","Kimberly","Paul","Emily","Andrew","Donna","Joshua","Michelle","Kenneth","Carol","Kevin","Amanda","Brian","Melissa","George","Deborah","Edward","Stephanie"];
const LAST_NAMES = ["Smith","Johnson","Williams","Brown","Jones","Garcia","Miller","Davis","Rodriguez","Martinez","Hernandez","Lopez","Gonzalez","Wilson","Anderson","Thomas","Taylor","Moore","Jackson","Martin","Lee","Perez","Thompson","White","Harris","Sanchez","Clark","Ramirez","Lewis","Robinson","Walker","Young","Allen","King","Wright","Scott","Torres","Nguyen","Hill","Flores"];
const STREETS = ["Maple St","Oak Ave","Cedar Ln","Pine Rd","Elm St","Washington Ave","Lake Dr","Hill St","Sunset Blvd","River Rd","Park Ave","Church St","Main St","Highland Ave","Forest Dr"];
const CITIES = [["Austin","TX"],["Columbus","OH"],["Charlotte","NC"],["Denver","CO"],["Seattle","WA"],["Phoenix","AZ"],["Richmond","VA"],["Portland","OR"],["Nashville","TN"],["Baltimore","MD"],["Tampa","FL"],["Sacramento","CA"]];
const CARD_BRANDS = [{ name: "Visa", prefix: "4" }, { name: "Mastercard", prefix: "5" }];

function pick(arr) { return arr[crypto.randomInt(0, arr.length)]; }
function digits(n) { let s = ""; for (let i = 0; i < n; i++) s += crypto.randomInt(0, 10); return s; }

function makeCustomer(id) {
    const first = pick(FIRST_NAMES);
    const last = pick(LAST_NAMES);
    const [city, state] = pick(CITIES);
    const brand = pick(CARD_BRANDS);
    const cardLast4 = digits(4);
    return {
        customerId: "CUS-" + String(id).padStart(9, "0"),
        firstName: first,
        lastName: last,
        email: (first + "." + last + id).toLowerCase() + "@" + pick(["mailbox","inboxnet","webmailpro","notarealisp"]) + ".com",
        phone: "(" + digits(3) + ") " + digits(3) + "-" + digits(4),
        address: {
            street: digits(4) + " " + pick(STREETS),
            city,
            state,
            zip: digits(5)
        },
        card: {
            brand: brand.name,
            last4: cardLast4,
            expMonth: crypto.randomInt(1, 13),
            expYear: crypto.randomInt(2027, 2031)
        },
        accountOpened: `20${crypto.randomInt(10, 24)}-${String(crypto.randomInt(1,13)).padStart(2,"0")}-${String(crypto.randomInt(1,28)).padStart(2,"0")}`,
        creditLimit: crypto.randomInt(1, 50) * 500
    };
}

const TOTAL_RECORDS = 50000;
console.log(`Generating ${TOTAL_RECORDS.toLocaleString()} synthetic customer records for the SSRF demo...`);
const CUSTOMERS = Array.from({ length: TOTAL_RECORDS }, (_, i) => makeCustomer(i + 1));
console.log("Done.");

function sendJson(res, status, obj) {
    const body = JSON.stringify(obj, null, 2);
    res.writeHead(status, { "Content-Type": "application/json" });
    res.end(body);
}

const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");

    if (url.pathname === "/latest/meta-data/iam/security-credentials/admin") {
        // Shaped exactly like a real AWS STS AssumeRole response.
        const expiry = new Date(Date.now() + 3600_000).toISOString();
        return sendJson(res, 200, {
            Code: "Success",
            LastUpdated: new Date().toISOString(),
            Type: "AWS-HMAC",
            AccessKeyId: "ASIA" + crypto.randomBytes(8).toString("hex").toUpperCase(),
            SecretAccessKey: crypto.randomBytes(30).toString("base64").replace(/[^A-Za-z0-9]/g, "").slice(0, 40),
            Token: crypto.randomBytes(120).toString("base64"),
            Expiration: expiry
        });
    }

    if (url.pathname === "/internal/s3/customers-export") {
        const offset = Number(url.searchParams.get("offset") || 0);
        const limit = Math.min(Number(url.searchParams.get("limit") || 25), 500);
        const page = CUSTOMERS.slice(offset, offset + limit);
        return sendJson(res, 200, {
            bucket: "alains-prod-customer-exports",
            key: "exports/2026-12-full-customer-table.json",
            totalRecords: CUSTOMERS.length,
            offset,
            limit,
            records: page
        });
    }

    sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, "127.0.0.1", () => {
    console.log(`Fake internal metadata service listening on http://127.0.0.1:${PORT} (loopback only)`);
    console.log(`  - credentials: http://127.0.0.1:${PORT}/latest/meta-data/iam/security-credentials/admin`);
    console.log(`  - data export: http://127.0.0.1:${PORT}/internal/s3/customers-export?offset=0&limit=25  (total: ${CUSTOMERS.length.toLocaleString()} records)`);
});
