const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const app = express();

app.get("/user", (req, res) => {
  const id = req.query.id;
  db.query(`SELECT * FROM users WHERE id = ${id}`);
});

app.get("/ping", (req, res) => {
  const host = req.query.host;
  exec("ping -c 1 " + host);
});

app.get("/greet", (req, res) => {
  const name = req.query.name;
  res.send("<h1>Hello " + name + "</h1>");
});

app.get("/file", (req, res) => {
  const f = req.query.name;
  fs.readFile("/data/" + f, () => {});
});

app.get("/fetch", async (req, res) => {
  const url = req.query.url;
  await fetch(url);
});
