// Generalized v4 dev fixture covering JS/TS v4 rules + guarded safe routes.
const express = require("express");
const path = require("path");
const fs = require("fs");
const serialize = require("node-serialize");
const app = express();

const SERVICE_API_KEY = "sup3r_s3cr3t_dev_api_key_9911";
const storeConfig = {
  host: "db.local",
  dbPassword: "AnotherLongNonPlaceholderValue!42",
};
const ENV_SECRET = process.env.SERVICE_TOKEN;
const DOCS_ROOT = path.resolve(__dirname, "docs");

// Vulnerable: tainted eval
app.get("/calc", (req, res) => {
  const out = eval(req.query.expr);
  res.json({ out });
});

// Vulnerable: node-serialize unserialize on request body
app.post("/restore", (req, res) => {
  const obj = serialize.unserialize(req.body.blob);
  res.json({ ok: Boolean(obj) });
});

// Vulnerable: open redirect
app.get("/go", (req, res) => {
  res.redirect(req.query.dest);
});

// Vulnerable: Math.random() in token generator
function generateInviteToken() {
  return Math.random().toString(36).slice(2);
}

// Safe: guarded path traversal (realpath/resolve + base + sep)
app.get("/doc", (req, res) => {
  const base = path.resolve(DOCS_ROOT);
  const target = path.resolve(base, String(req.query.name || ""));
  if (!target.startsWith(base + path.sep)) {
    return res.status(400).send("invalid");
  }
  return res.send(fs.readFileSync(target, "utf8"));
});

// Safe: relative-path guarded redirect
app.get("/safe-go", (req, res) => {
  const target = String(req.query.dest || "/");
  if (!target.startsWith("/") || target.startsWith("//") || target.includes("\\")) {
    return res.status(400).send("blocked");
  }
  return res.redirect(target);
});

// Safe: non-security UI shuffle
function pickRandomTheme(themes) {
  return themes[Math.floor(Math.random() * themes.length)];
}

module.exports = { app, storeConfig, ENV_SECRET, generateInviteToken, pickRandomTheme };
