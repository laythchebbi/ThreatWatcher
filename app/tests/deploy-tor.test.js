require("./helpers/env");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.join(__dirname, "..", "..");
const read = (p) => fs.readFileSync(path.join(root, p), "utf8");

/** @param {string} compose @param {string} name */
function serviceBlock(compose, name) {
  const lines = compose.split("\n");
  const start = lines.findIndex((l) => l === `  ${name}:`);
  assert.notEqual(start, -1, `service ${name} exists`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^\S/.test(lines[i]) || /^ {2}\S/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join("\n");
}

test("compose has a tor service on the internal network only, with no published port", () => {
  const compose = read("deploy/docker-compose.yml");
  const tor = serviceBlock(compose, "tor");
  assert.doesNotMatch(tor, /^\s*ports:/m);
  assert.match(tor, /networks: \[internal\]/);
  assert.doesNotMatch(tor, /coolify/);
  assert.match(tor, /restart: unless-stopped/);
  assert.match(tor, /healthcheck:/);
});

test("the app gets the SOCKS URL and waits for tor", () => {
  const app = serviceBlock(read("deploy/docker-compose.yml"), "app");
  assert.match(app, /TOR_SOCKS_URL: socks5:\/\/tor:9050/);
  assert.match(app, /depends_on: \[mongo, tor\]/);
});

test("torrc is client-only and restricts SOCKS to private ranges", () => {
  const torrc = read("deploy/tor/torrc");
  for (const line of [
    "SocksPort 0.0.0.0:9050",
    "SocksPolicy accept 172.16.0.0/12",
    "SocksPolicy accept 10.0.0.0/8",
    "SocksPolicy accept 192.168.0.0/16",
    "SocksPolicy reject *",
    "ORPort 0",
    "ExitRelay 0",
    "ClientOnly 1",
    "Log notice stdout",
    "DataDirectory /var/lib/tor",
  ]) {
    assert.ok(torrc.split("\n").includes(line), `torrc has "${line}"`);
  }
  assert.ok(
    torrc.indexOf("SocksPolicy reject *") > torrc.indexOf("SocksPolicy accept 192.168.0.0/16")
  );
});

test("the tor image runs as debian-tor", () => {
  const df = read("deploy/tor/Dockerfile");
  assert.match(df, /^FROM debian:bookworm-slim/m);
  assert.match(df, /^USER debian-tor/m);
});

test("the Python crawler and its units are gone", () => {
  for (const p of [
    "app/scripts/darkweb_crawl.py",
    "app/scripts/seed-sources.js",
    "app/data/darkweb-sources.json",
    "deploy/systemd/threat-watcher-crawl.service",
    "deploy/systemd/threat-watcher-crawl.timer",
  ]) {
    assert.equal(fs.existsSync(path.join(root, p)), false, `${p} removed`);
  }
  assert.equal(JSON.parse(read("app/package.json")).scripts["seed:sources"], undefined);
});
