const express = require("express");
const serialize = require("node-serialize");
const path = require("path");
const fs = require("fs");
const app = express();

const sessionSecretValue = "kL9!pR3$xT7@mQ2#vN8&zW4";
const dbCfg = { host: "localhost", password: "ProdDbPassword#98765" };

app.get("/calc", (req, res) => {
  const expr = req.query.expr;
  const out = eval(expr);
  res.send(String(out));
});

app.post("/restore", (req, res) => {
  const payload = req.body.blob;
  const obj = serialize.unserialize(payload);
  res.json(obj);
});

app.get("/go", (req, res) => {
  res.redirect(req.query.target);
});

function buildResetToken() {
  return Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
}

app.get("/safe-file", (req, res) => {
  const base = path.resolve("/srv/public");
  const target = path.resolve(base, String(req.query.p || ""));
  if (!target.startsWith(base + path.sep)) {
    return res.status(400).send("forbidden");
  }
  return fs.readFileSync(target, "utf8");
});

app.get("/safe-redir", (req, res) => {
  const nxt = String(req.query.next || "/");
  if (!nxt.startsWith("/") || nxt.startsWith("//") || nxt.includes("\\")) {
    return res.status(400).send("bad redirect");
  }
  return res.redirect(nxt);
});

function shuffleCards(cards) {
  return cards.sort(() => Math.random() - 0.5);
}

module.exports = { app, dbCfg, buildResetToken, shuffleCards };
