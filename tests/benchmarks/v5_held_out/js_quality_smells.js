// v5 held-out JS quality fixture: unused import/var, ignored error callback, unhandled await.
const fs = require("fs");
const os = require("os");

function readConfig(filePath, cb) {
  const unusedTemp = 42;
  fs.readFile(filePath, "utf8", (err, data) => {
    cb(data);
  });
}

async function fetchRemote(client, url) {
  const response = await client.get(url);
  return response.data;
}

module.exports = { readConfig, fetchRemote };
