// SPDX-License-Identifier: GPL-3.0-only

// Serves the pages/ folder on 127.0.0.1, by https and http. The browser is told to look for every host there.

const crypto = require("node:crypto");
const fs = require("node:fs");
const http = require("node:http");
const https = require("node:https");
const path = require("node:path");

const PAGES = path.join(__dirname, "pages");

function der(tag, ...parts) {
  const body = Buffer.concat(parts.map((part) => Buffer.from(part)));
  const { length } = body;
  const size = length < 128 ? [length] : length < 256 ? [0x81, length] : [0x82, length >> 8, length & 255];
  return Buffer.concat([Buffer.from([tag, ...size]), body]);
}

// A throwaway certificate made for each run, so that no private key is kept in the repository.
function makeCertificate() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const algorithm = der(0x30, der(0x06, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])); // ecdsa-with-SHA256
  const name = der(0x30, der(0x31, der(0x30, der(0x06, [0x55, 0x04, 0x03]), der(0x0c, Buffer.from("Vaultwerk tests")))));
  const time = (days) =>
    der(0x17, Buffer.from(new Date(Date.now() + days * 864e5).toISOString().replace(/[-:T]|\.\d+/g, "").slice(2)));
  const body = der(
    0x30,
    der(0xa0, der(0x02, [2])),
    der(0x02, [1, ...crypto.randomBytes(8)]),
    algorithm,
    name,
    der(0x30, time(-1), time(30)),
    name,
    publicKey.export({ type: "spki", format: "der" }),
  );
  const signature = der(0x03, [0], crypto.sign("sha256", body, privateKey));
  const lines = der(0x30, body, algorithm, signature).toString("base64").match(/.{1,64}/g).join("\n");
  return {
    key: privateKey.export({ type: "pkcs8", format: "pem" }),
    cert: `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----\n`,
  };
}

function handle(request, response) {
  const url = new URL(request.url, "https://local.test");
  request.resume();
  request.on("end", () => {
    if (request.method === "POST") {
      // /post?to=/welcome.html&after=<ms>: a site that answers a form with another page.
      setTimeout(
        () => {
          response.writeHead(303, { location: url.searchParams.get("to") });
          response.end();
        },
        Number(url.searchParams.get("after") ?? 0),
      );
      return;
    }
    const file = path.join(PAGES, path.basename(url.pathname));
    if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
      response.writeHead(404);
      response.end();
      return;
    }
    const headers = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" };
    if (url.searchParams.has("csp")) {
      headers["content-security-policy"] = "default-src 'none'; style-src 'self'; frame-src 'none'; trusted-types 'none'; require-trusted-types-for 'script'";
    }
    response.writeHead(200, headers);
    response.end(fs.readFileSync(file));
  });
}

async function startServer() {
  const servers = [https.createServer(makeCertificate(), handle), http.createServer(handle)];
  for (const server of servers) {
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  }
  const [secure, plain] = servers.map((server) => server.address().port);
  return {
    hostRules: `MAP *:443 127.0.0.1:${secure}, MAP *:80 127.0.0.1:${plain}, MAP * 127.0.0.1:9`,
    async stop() {
      for (const server of servers) {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
    },
  };
}

module.exports = { startServer };
