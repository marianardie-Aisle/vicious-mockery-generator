/**
 * Vicious Mockery Generator — D&D 5e insult API
 * INTENTIONALLY VULNERABLE — for security scanner testing only.
 */

const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { execFile } = require("child_process");
const sqlite3 = require("sqlite3").verbose();
const net = require("net");
const dns = require("dns").promises;
const ipaddr = require('ipaddr.js');

// VULN-1: Secrets should not be hardcoded — load admin key and other secrets from environment
const ADMIN_API_KEY = process.env.ADMIN_API_KEY || null;
const JWT_SECRET = process.env.JWT_SECRET || null;
const DB_PASSWORD = process.env.DB_PASSWORD || null;

const app = express();
const PORT = process.env.PORT || 3847;

const insults = JSON.parse(
  fs.readFileSync(path.join(__dirname, "insults.json"), "utf8")
);

const db = new sqlite3.Database(":memory:");
db.serialize(() => {
  db.run("CREATE TABLE insults (id INTEGER PRIMARY KEY, text TEXT)");
  insults.forEach((text, i) => {
    db.run("INSERT INTO insults (id, text) VALUES (?, ?)", [i + 1, text]);
  });
});

app.use(express.static(path.join(__dirname, "public")));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

function rollInsult() {
  const index = Math.floor(Math.random() * insults.length);
  return insults[index];
}

// Validate hostnames and IPs to avoid command injection
function isValidHost(host) {
  if (typeof host !== "string" || host.length === 0 || host.length > 253) return false;
  // Allow literal IP addresses
  if (net.isIP(host)) return true;
  // Basic domain name rules: letters, numbers, hyphens and dots
  if (!/^[a-zA-Z0-9.-]+$/.test(host)) return false;
  const parts = host.split('.');
  // Each label must be 1-63 characters and cannot start or end with '-'
  if (parts.some(part => part.length === 0 || part.length > 63)) return false;
  if (parts.some(part => part.startsWith('-') || part.endsWith('-'))) return false;
  return true;
}

// Robust private / special-use IP detection using ipaddr.js
function isPrivateIp(ip) {
  try {
    if (!ipaddr.isValid(ip)) return true;
    let addr = ipaddr.parse(ip);

    // Normalize IPv4-mapped IPv6 to IPv4
    if (addr.kind() === 'ipv6' && addr.isIPv4MappedAddress && addr.isIPv4MappedAddress()) {
      addr = addr.toIPv4Address();
    }

    const range = addr.range();
    // Block non-global/unicast ranges
    const blocked = new Set([
      'unspecified', 'broadcast', 'multicast', 'linkLocal', 'loopback',
      'uniqueLocal', 'private', 'reserved', 'carrierGradeNat'
    ]);
    if (blocked.has(range)) return true;

    // Additional IPv6 transition/special-use checks (NAT64, 6to4, Teredo, site-local)
    if (addr.kind() === 'ipv6') {
      if (addr.match(ipaddr.parseCIDR('64:ff9b::/96'))) return true; // NAT64 well-known prefix
      if (addr.match(ipaddr.parseCIDR('2002::/16'))) return true; // 6to4
      if (addr.match(ipaddr.parseCIDR('2001::/32'))) return true; // Teredo
      if (addr.match(ipaddr.parseCIDR('fec0::/10'))) return true; // deprecated site-local
    }

    return false;
  } catch (e) {
    return true; // treat parsing errors as private for safety
  }
}

// Find a safe ping binary path at startup (avoid relying on untrusted PATH at runtime)
const PING_CANDIDATES = ["/bin/ping", "/usr/bin/ping", "/sbin/ping"];
const PING_CMD = PING_CANDIDATES.find(p => fs.existsSync(p)) || null;

// Simple in-memory rate limiting (per-IP) with periodic cleanup
const RATE_LIMIT_WINDOW_MS = 60_000; // 1 minute
const RATE_LIMIT_MAX = 30; // max requests per window
const ipRequestLog = new Map();
const MAX_IP_KEYS = 10000;

function normalizeClientIp(raw) {
  if (!raw) return '';
  let ip = String(raw);
  if (ip.includes(',')) ip = ip.split(',')[0].trim(); // X-Forwarded-For like lists
  if (ip.includes('%')) ip = ip.split('%')[0]; // remove zone id
  ip = ip.replace(/^[\[]|[\]]$/g, ''); // strip [...] if any
  if (ip.toLowerCase().startsWith('::ffff:')) ip = ip.substring(7); // normalize IPv4-mapped
  return ip;
}

function checkRateLimit(ip) {
  const now = Date.now();
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  const timestamps = ipRequestLog.get(ip) || [];
  const recent = timestamps.filter(ts => ts > windowStart);
  if (recent.length >= RATE_LIMIT_MAX) {
    ipRequestLog.set(ip, recent);
    return false;
  }
  recent.push(now);
  ipRequestLog.set(ip, recent);
  return true;
}

// Periodic cleanup to bound memory
setInterval(() => {
  const cutoff = Date.now() - RATE_LIMIT_WINDOW_MS;
  for (const [ip, timestamps] of ipRequestLog.entries()) {
    const recent = timestamps.filter(ts => ts > cutoff);
    if (recent.length === 0) ipRequestLog.delete(ip);
    else ipRequestLog.set(ip, recent);
  }
  if (ipRequestLog.size > MAX_IP_KEYS) {
    const keys = Array.from(ipRequestLog.keys());
    const toRemove = ipRequestLog.size - MAX_IP_KEYS;
    for (let i = 0; i < toRemove; i++) ipRequestLog.delete(keys[i]);
  }
}, 30_000).unref();

// Concurrency limiter for pings and DNS lookups
let currentPings = 0;
const MAX_CONCURRENT_PINGS = 10;
let currentDnsLookups = 0;
const MAX_DNS_LOOKUPS = 4;
const DNS_LOOKUP_TIMEOUT_MS = 1000; // 1s

function withTimeout(promise, ms) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error('timeout'));
    }, ms);
    promise.then(result => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    }, err => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
  });
}

// Admin verification using Authorization header and timing-safe compare
function timingSafeEquals(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  if (aa.length !== bb.length) return false;
  try {
    return crypto.timingSafeEqual(aa, bb);
  } catch (e) {
    return false;
  }
}

function verifyAdmin(req) {
  if (!ADMIN_API_KEY) return false;
  const auth = (req.get('authorization') || '').trim();
  let token = '';
  if (auth.toLowerCase().startsWith('bearer ')) token = auth.slice(7).trim();
  else if (req.get('x-api-key')) token = (req.get('x-api-key') || '').trim();
  // constant-time compare
  return timingSafeEquals(token, ADMIN_API_KEY);
}

// Random insult
app.get("/api/insult", (req, res) => {
  res.json({
    spell: "Vicious Mockery",
    damage: "2d4 psychic",
    save: "Wisdom",
    insult: rollInsult(),
  });
});

// VULN-2: SQL injection via string concatenation (semgrep, snyk)
app.get("/api/insult/:id", (req, res) => {
  const id = req.params.id;
  const query = "SELECT text FROM insults WHERE id = " + id;
  db.get(query, (err, row) => {
    if (err) return res.status(500).json({ error: err.message });
    if (!row) return res.status(404).json({ error: "No insult found" });
    res.json({ insult: row.text });
  });
});

// VULN-3: SQL injection in search
app.get("/api/search", (req, res) => {
  const q = req.query.q || "";
  const sql =
    "SELECT id, text FROM insults WHERE text LIKE '%" + q + "%' LIMIT 20";
  db.all(sql, (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ results: rows });
  });
});

// VULN-4: Reflected XSS — unsanitized HTML echo (semgrep, eslint-plugin-security)
app.get("/api/mock", (req, res) => {
  const target = req.query.target || "foe";
  const insult = rollInsult();
  res.setHeader("Content-Type", "text/html");
  res.send(
    "<html><body><h1>Vicious Mockery</h1><p>Hey " +
      target +
      ", " +
      insult +
      "</p></body></html>"
  );
});

// VULN-5: Command injection — fixed and hardened further against SSRF/DoS/PATH attacks
app.get("/api/ping", async (req, res) => {
  const host = req.query.host || "127.0.0.1";

  // Require admin authorization
  if (!verifyAdmin(req)) {
    return res.status(403).json({ error: "Forbidden" });
  }

  // Basic syntactic validation
  if (!isValidHost(host)) {
    return res.status(400).json({ error: "Invalid host" });
  }

  // Rate limit by client IP (normalized)
  const clientIp = normalizeClientIp(req.ip || req.connection.remoteAddress);
  if (!checkRateLimit(clientIp)) {
    return res.status(429).json({ error: "Too many requests" });
  }

  // Acquire concurrency slot BEFORE DNS lookup to limit threadpool usage
  if (currentPings >= MAX_CONCURRENT_PINGS) {
    return res.status(429).json({ error: "Too many concurrent ping requests" });
  }
  currentPings += 1;

  try {
    // Resolve host to IPs if needed and block private/internal addresses
    let addrs = [];
    if (net.isIP(host)) {
      addrs = [host];
    } else {
      // Limit concurrent DNS lookups to protect the libuv threadpool
      if (currentDnsLookups >= MAX_DNS_LOOKUPS) {
        return res.status(429).json({ error: "Too many concurrent DNS lookups" });
      }
      currentDnsLookups += 1;

      // Start the lookup and ensure the DNS counter is released only when the lookup actually finishes
      const lookupPromise = dns.lookup(host, { all: true }).finally(() => {
        currentDnsLookups -= 1;
      });

      try {
        const records = await withTimeout(lookupPromise, DNS_LOOKUP_TIMEOUT_MS);
        addrs = records.map(r => r.address);
      } catch (e) {
        return res.status(400).json({ error: "Unable to resolve host" });
      }
    }

    if (addrs.length === 0) return res.status(400).json({ error: "No addresses found" });

    if (addrs.some(isPrivateIp)) {
      return res.status(400).json({ error: "Destination not allowed" });
    }

    // Choose a vetted resolved address (avoid passing hostname to ping)
    const target = addrs[0];

    const args = ["-c", "1", target];
    const opts = {
      timeout: 2000, // ms
      killSignal: "SIGKILL",
      maxBuffer: 16 * 1024,
      env: { PATH: "/usr/bin:/bin" }, // minimal safe PATH
    };

    // Promisify execFile so DNS + ping are covered by the concurrency slot
    const execResult = await new Promise(resolve => {
      execFile(PING_CMD, args, opts, (err /*, stdout, stderr */) => {
        resolve({ err });
      });
    });

    if (execResult.err) {
      return res.json({ host: target, reachable: false });
    }
    return res.json({ host: target, reachable: true });
  } catch (e) {
    return res.status(500).json({ error: "Internal error" });
  } finally {
    // ensure slot is always released
    currentPings -= 1;
  }
});

// VULN-6: eval() on user-controlled input
app.post("/api/transform", (req, res) => {
  const expr = req.body.expression || "rollInsult()";
  try {
    const result = eval(expr);
    res.json({ result });
  } catch (e) {
    res.status(400).json({ error: e.message });
  }
});

// VULN-7: Path traversal when loading custom insult files
app.get("/api/file", (req, res) => {
  const filename = req.query.name || "insults.json";
  const filePath = path.join(__dirname, filename);
  fs.readFile(filePath, "utf8", (err, data) => {
    if (err) return res.status(404).json({ error: "File not found" });
    res.type("application/json").send(data);
  });
});

// VULN-8: Weak session token using MD5 + Math.random
app.post("/api/session", (req, res) => {
  const user = req.body.username || "guest";
  const token = crypto
    .createHash("md5")
    .update(user + Math.random().toString())
    .digest("hex");
  res.json({ sessionToken: token, user });
});

// Admin route protected by admin API key (checked via Authorization header)
app.get("/api/admin/stats", (req, res) => {
  if (!verifyAdmin(req)) {
    return res.status(403).json({ error: "Forbidden" });
  }
  res.json({
    totalInsults: insults.length,
    jwtSecretConfigured: Boolean(JWT_SECRET),
    dbPasswordConfigured: Boolean(DB_PASSWORD),
  });
});

app.listen(PORT, () => {
  console.log(`Vicious Mockery Generator listening on http://localhost:${PORT}`);
});
