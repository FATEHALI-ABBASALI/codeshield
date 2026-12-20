const express = require("express");
const { execSync } = require("child_process");
const fs = require("fs");
const axios = require("axios");
const app = express();

app.get("/q", (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM items WHERE name = '" + q + "'");
});

app.get("/run", (req, res) => {
  execSync("ls " + req.body.dir);
});

app.get("/page", (req, res) => {
  res.send("<p>" + req.query.text + "</p>");
});

app.get("/read", (req, res) => {
  return fs.readFileSync("/opt/files/" + req.params.file);
});

app.get("/proxy", async (req, res) => {
  await axios.get(req.query.target);
});

app.get("/safe_q", (req, res) => {
  db.query("SELECT * FROM items WHERE name = $1", [req.query.q]);
});

app.get("/safe_read", (req, res) => {
  const base = path.basename(req.params.file);
  return fs.readFileSync("/opt/files/" + base);
});
