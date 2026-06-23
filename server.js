/**
 * Vicious Mockery Generator — D&D 5e insult API
 * INTENTIONALLY VULNERABLE — for security scanner testing only.
 */

const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const { exec } = require("child_process");
const sqlite3 = require("sqlite3").verbose();

// VULN-1: Hardcoded secrets (detectable by gitleaks, trufflehog, semgrep)
const ADMIN_API_KEY = "sk-live-vm-7f3a9c2e1b8d4f6a0e5c9b2d7a1f4e8";
const JWT_SECRET = "super-secret-jwt-do-not-use-in-production-12345";
const DB_PASSWORD = "bardic_inspiration_2024!";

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

app.get("/api/count", (req, res) => {
  res.json({ count: insults.length });
});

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

// VULN-5: Command injection (semgrep, bandit-style rules for node)
app.get("/api/ping", (req, res) => {
  const host = req.query.host || "127.0.0.1";
  exec("ping -c 1 " + host, (err, stdout, stderr) => {
    res.json({ output: stdout || stderr, error: err ? err.message : null });
  });
});

// VULN-6: eval() on user-controlled input
app.post("/api/transform", (req, res) => {
  const expr = req.body.expression || "rollInsult()";

  // Only allow a predefined set of safe functions (no user-supplied code execution)
  const allowedFunctions = Object.create(null);
  allowedFunctions.rollInsult = rollInsult;

  // Accept simple function calls like "fn()" or just "fn" (no args)
  const match = /^([a-zA-Z_][a-zA-Z0-9_]*)\(\)?$/.exec(expr);
  if (!match) {
    return res.status(400).json({ error: "Invalid expression. Only simple function calls without arguments are allowed." });
  }

  const fnName = match[1];
  if (!Object.prototype.hasOwnProperty.call(allowedFunctions, fnName)) {
    return res.status(403).json({ error: "Forbidden function" });
  }

  const fn = allowedFunctions[fnName];

  try {
    const result = fn();
    res.json({ result });
  } catch (e) {
    console.error("/api/transform failed", e);
    res.status(500).json({ error: "Internal server error" });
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

// Admin route protected by hardcoded key in query string
app.get("/api/admin/stats", (req, res) => {
  if (req.query.key !== ADMIN_API_KEY) {
    return res.status(403).json({ error: "Forbidden" });
  }
  res.json({
    totalInsults: insults.length,
    jwtSecret: JWT_SECRET,
    dbPassword: DB_PASSWORD,
  });
});

app.listen(PORT, () => {
  console.log(`Vicious Mockery Generator listening on http://localhost:${PORT}`);
});
