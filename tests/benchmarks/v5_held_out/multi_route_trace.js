// v5 held-out fixture (created BEFORE v5 rule edits):
// Multi-route Express file testing trace isolation, consecutive secrets,
// object literal secrets, placeholder/label/env exclusions, and sink line precision.
const express = require("express");
const { exec } = require("child_process");
const path = require("path");
const fs = require("fs");
const router = express.Router();

const BILLING_SECRET = "Bill1ng_S3cr3t_Tok3n_9182";
const WEBHOOK_TOKEN = "Wh00k_S1gn1ng_K3y_7744";
const CACHE_KEY = "Cach3_Pr1vat3_K3y_5521";

const dbSettings = {
  host: "cache.internal",
  masterPassword: "DbM4st3r_P4ssw0rd_8833",
  signingSecret: "S1gn1ng_Obj3ct_K3y_2299",
};

const LABEL_PASSWORD_PROMPT = "Please enter your account password";
const RUNTIME_TOKEN = process.env.RUNTIME_TOKEN;

router.get("/alpha", (req, res) => {
  const userTag = req.query.tag;
  res.send("<b>" + userTag + "</b>");
});

router.get("/beta", (req, res) => {
  const hostArg = req.query.node;
  exec("uptime && echo " + hostArg, (err, out) => {
    res.type("text/plain").send(out);
  });
});

router.get("/gamma", (req, res) => {
  const docName = req.params.doc;
  const fullPath = path.join("/srv/docs", docName);
  res.type("text/plain").send(fs.readFileSync(fullPath, "utf8"));
});

router.get("/delta", (req, res) => {
  // Source and sink on the SAME single line
  res.redirect(req.query.dest);
});

function createResetOtp() {
  const code = Math.random().toString(36).slice(2);
  return code;
}

module.exports = { router, dbSettings, LABEL_PASSWORD_PROMPT, RUNTIME_TOKEN, createResetOtp };
