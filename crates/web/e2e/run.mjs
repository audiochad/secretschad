// Usage: node crates/web/e2e/run.mjs   (after `cargo build` and `cargo xtask web --issuer http://localhost:18470 --web http://localhost:18300`)
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, extname, normalize } from "node:path";
import assert from "node:assert/strict";

const API = "http://localhost:18470", WEB = "http://localhost:18300";
const root = new URL("../../../", import.meta.url).pathname;
const dist = join(root, "target/web"), bin = (n) => join(root, "target/debug", n);
const dir = mkdtempSync(join(tmpdir(), "secrets-e2e-"));
const children = [];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, f, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
    const v = await Promise.resolve().then(f).catch(() => null);
    if (v) return v;
  }
  throw new Error("timeout: " + what);
}

const headers = Object.fromEntries(readFileSync(join(dist, "_headers"), "utf8").split("/.well-known/")[0].split("\n").filter((l) => l.startsWith("  "))
  .map((l) => { const i = l.indexOf(":"); return [l.slice(2, i), l.slice(i + 1).trim()]; }));
delete headers["Strict-Transport-Security"];
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm", ".json": "application/json", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain" };
const web = createServer((req, res) => {
  let p = join(dist, normalize(new URL(req.url, WEB).pathname));
  if (existsSync(p) && statSync(p).isDirectory()) p = join(p, "index.html");
  if (!p.startsWith(dist) || !existsSync(p)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { ...headers, "Content-Type": types[extname(p)] ?? "application/json" });
  res.end(readFileSync(p));
}).listen(18300, "localhost");

class Page {
  constructor(ws) {
    this.ws = ws; this.id = 0; this.waiting = new Map(); this.problems = [];
    ws.onmessage = (m) => {
      const d = JSON.parse(m.data);
      if (d.id) { const [ok, bad] = this.waiting.get(d.id); d.error ? bad(new Error(d.error.message)) : ok(d.result); }
      else if (d.method === "Log.entryAdded" && ["error", "warning"].includes(d.params.entry.level)) this.problems.push(d.params.entry.text);
      else if (d.method === "Runtime.exceptionThrown") this.problems.push(d.params.exceptionDetails.exception?.description ?? d.params.exceptionDetails.text);
    };
  }
  send(method, params = {}) { return new Promise((ok, bad) => { this.waiting.set(++this.id, [ok, bad]); this.ws.send(JSON.stringify({ id: this.id, method, params })); }); }
  async js(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.text);
    return r.result.value;
  }
  has(sel) { return until(sel, () => this.js(`!!document.querySelector(${JSON.stringify(sel)})`)); }
  async text(sel) { await this.has(sel); return until(sel + " text", () => this.js(`document.querySelector(${JSON.stringify(sel)})?.textContent`)); }
  async click(sel) { await this.has(sel); await this.js(`document.querySelector(${JSON.stringify(sel)}).click()`); }
  async type(sel, v) { await this.has(sel); await this.js(`{const e=document.querySelector(${JSON.stringify(sel)}); e.value=${JSON.stringify(v)}; e.dispatchEvent(new Event("input",{bubbles:true}))}`); }
  async go(url) { await this.send("Page.bringToFront"); await this.send("Page.navigate", { url }); await until("load " + url, () => this.js(`location.href === ${JSON.stringify(url)} && !!document.querySelector("main")`)); }
}

function cli(args, input = "") {
  const r = spawnSync(bin("secrets-chad"), args, { input, encoding: "utf8", cwd: dir, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "cfg"), SECRETS_HOST: WEB } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}
function cliLive(args) {
  const c = spawn(bin("secrets-chad"), args, { cwd: dir, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "cfg"), SECRETS_HOST: WEB } });
  const s = { err: "", code: null, stdin: c.stdin }; c.stderr.on("data", (d) => (s.err += d)); c.on("exit", (x) => (s.code = x)); children.push(c); return s;
}

try {
  const config = join(dir, "server.toml");
  writeFileSync(config, `public_listen = "127.0.0.1:18470"\ndatabase = "sqlite://${join(dir, "s.db")}"\nissuer = "${API}"\nweb_origins = ["${WEB}"]\n[rate_limits]\nauth_per_minute = 1000\n`);
  children.push(spawn(bin("secrets-server"), ["--config", config], { stdio: "inherit" }));
  await until("server", async () => (await fetch(API + "/healthz")).ok);
  const invite = spawnSync(bin("secrets-server"), ["--config", config, "admin", "invite"], { encoding: "utf8" }).stdout.trim();
  assert.ok(invite.startsWith(WEB + "/signup?invite="));
  const served = await (await fetch(API + "/.well-known/secrets-server")).json();
  assert.deepEqual(await (await fetch(WEB + "/.well-known/secrets-server")).json(), served, "same discovery document at both origins");

  const chrome = spawn(process.env.CHROMIUM ?? "chromium", ["--headless=new", "--remote-debugging-port=0", "--no-first-run", `--user-data-dir=${join(dir, "chrome")}`, "about:blank"], { stdio: "ignore" });
  children.push(chrome);
  const port = await until("devtools", () => readFileSync(join(dir, "chrome/DevToolsActivePort"), "utf8").split("\n")[0]);
  const target = await until("page", async () => (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page"));
  const ws = new WebSocket(target.webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r));
  const page = (globalThis.page = new Page(ws));
  for (const d of ["Page", "Runtime", "Log", "WebAuthn"]) await page.send(d + ".enable");
  await page.send("Emulation.setFocusEmulationEnabled", { enabled: true });
  const { authenticatorId: auth } = await page.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true } });

  await page.send("Page.addScriptToEvaluateOnNewDocument", { source: `for (const n of ["create","get"]) { const f = CredentialsContainer.prototype[n]; CredentialsContainer.prototype[n] = function (o) { return f.call(this, o).then((r) => { window.__last = n + " ok prf=" + !!r?.getClientExtensionResults()?.prf?.results; return r; }, (e) => { window.__last = n + " " + e.name + ": " + e.message; throw e; }); }; }` });
  await page.go(invite);
  await page.type("#new-handle", "jane"); await page.type("#new-name", "Jane Doe"); await page.click("#signup");
  const key = await page.text("#recovery");
  assert.match(key, /^([0-9A-HJKMNP-TV-Z]{4}-){13}[0-9A-HJKMNP-TV-Z]{4}$/);
  const groups = (await page.text("#wanted")).split(", ").map((i) => key.split("-")[i - 1]);
  await page.type("#groups", "AAAA BBBB CCCC DDDD"); await page.click("#saved");
  await until("rejected", async () => (await page.text("#message")).includes("do not match"));
  await page.type("#groups", groups.join(" ").toLowerCase()); await page.click("#saved"); await page.has("#done");
  const fingerprint = await page.text("#fingerprint");
  console.log("signup ok");

  await page.go(invite); await page.type("#new-handle", "eve"); await page.type("#new-name", "Eve"); await page.click("#signup");
  await until("used invite", async () => (await page.text("#message")).includes("404"));

  const login = cliLive(["login", "--name", "laptop", "--yes"]);
  const code = (await until("user code", () => login.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  const device = login.err.match(/Device fingerprint: (\S+)/)[1];
  await page.go(`${WEB}/device?user_code=${code}`); await page.click("#login");
  assert.equal(await page.text("#fingerprint"), fingerprint, "same identity after a new login");
  assert.equal(await page.js("document.querySelector('#code').value"), code);
  await page.click("#show");
  assert.equal(await page.text("#device-fingerprint"), device); assert.equal(await page.text("#device-name"), "laptop");
  assert.equal(await page.text("#device-scope"), "your full account");
  await page.click("#approve"); await page.has("#approved");
  const asked = (n) => until("fingerprint prompt " + n, () => login.err.split("from the browser: ").length > n);
  await asked(1); login.stdin.write("yes\n"); await asked(2); login.stdin.write(fingerprint.toLowerCase() + "\n");
  await until("cli login", () => login.code !== null); assert.equal(login.code, 0, login.err);

  const wrong = cliLive(["--yes", "login", "--name", "other"]);
  const code0 = (await until("user code", () => wrong.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code0}`); await page.click("#login"); await page.has("#fingerprint"); await page.click("#show"); await page.click("#approve"); await page.has("#approved");
  await until("prompt", () => wrong.err.includes("from the browser: ")); wrong.stdin.end();
  await until("refused", () => wrong.code !== null); assert.equal(wrong.code, 6, "--yes does not skip the identity check");
  console.log("device login ok");

  const made = cli(["project", "create", "shop", "--env", "production"]); assert.equal(made.code, 0, made.err);
  const [project, env] = made.out.trim().split("\t");
  assert.equal(cli(["init", "-p", "shop", "-e", "production"]).code, 0);
  assert.equal(cli(["set", "API_KEY"], "s3cret").code, 0);
  assert.equal(cli(["get", "API_KEY"]).out, "s3cret");

  const enroll = cliLive(["device", "enroll", "--name", "server", "--access", "read", "--out", "machine.key"]);
  const code2 = (await until("enroll code", () => enroll.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code2}`); await page.click("#login"); await page.has("#fingerprint"); await page.click("#show");
  assert.equal(await page.text("#device-scope"), `project ${project}: ${env} (read)`);
  await page.click("#approve"); await page.has("#approved");
  await until("enrolled", () => enroll.code !== null); assert.equal(enroll.code, 0, enroll.err);
  assert.equal(statSync(join(dir, "machine.key")).mode & 0o777, 0o600);
  const machine = (args, input) => spawnSync(bin("secrets-chad"), args, { input: input ?? "", encoding: "utf8", cwd: dir, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "m"), SECRETS_DEVICE: readFileSync(join(dir, "machine.key"), "utf8") } });
  assert.equal(machine(["get", "API_KEY"]).stdout, "s3cret"); assert.equal(machine(["set", "API_KEY"], "x").status, 4);
  console.log("machine device ok");

  await page.go(WEB + "/"); await page.click("#login"); await page.has("#fingerprint"); await page.click("#devices");
  await until("device list", async () => (await page.js("document.querySelectorAll('li').length")) === 2);
  const at = await page.js("[...document.querySelectorAll('li')].findIndex((l) => l.textContent.includes('laptop'))");
  await page.js(`document.querySelectorAll('li')[${at}].querySelector('.revoke').click()`); await page.has(".revoked");
  const theme = () => page.js("document.documentElement.getAttribute('data-theme')");
  await page.click("#theme"); const first = await theme(); await page.click("#theme"); assert.notEqual(await theme(), first); assert.ok(["light", "dark"].includes(await theme()));
  assert.equal(await page.js("document.fonts.ready.then(() => [...document.fonts].filter((f) => f.status === 'loaded').length)"), 2, "both fonts load under the CSP");
  assert.equal(cli(["get", "API_KEY"]).code, 3, "a revoked device loses access");
  assert.equal(machine(["get", "API_KEY"]).stdout, "s3cret", "machine devices keep working");
  console.log("revocation ok");

  await page.click("#activity"); await page.has(".row");
  const activity = (await page.js("[...document.querySelectorAll('.row span:first-child')].map((e) => e.textContent)")).reverse();
  const pair = ["Login with a passkey", "Device approved", "Device logged in"];
  assert.deepEqual(activity, ["You created the account", ...pair, ...pair, "Login with a passkey", "Login with a passkey", "Device revoked"]);
  console.log("activity ok");

  await page.send("WebAuthn.clearCredentials", { authenticatorId: auth });
  await page.go(WEB + "/recover/"); await page.type("#recover-handle", "jane");
  await page.type("#recover-key", key.replace(/.$/, (c) => (c === "0" ? "1" : "0"))); await page.click("#recover");
  await until("bad key", async () => (await page.text("#message")).includes("recovery key"));
  await page.type("#recover-key", key); await page.click("#recover");
  assert.equal(await page.text("#fingerprint"), fingerprint, "recovery gives the same identity");
  await page.go(WEB + "/"); await page.click("#login"); assert.equal(await page.text("#fingerprint"), fingerprint, "the new passkey works");

  const again = cliLive(["login", "--name", "laptop2"]);
  const code3 = (await until("user code", () => again.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code3}`); await page.click("#login"); await page.has("#fingerprint"); await page.click("#show"); await page.click("#approve"); await page.has("#approved");
  await until("prompt", () => again.err.includes("from the browser: ")); again.stdin.write(fingerprint + "\n"); await until("login", () => again.code !== null);
  assert.equal(again.code, 0, again.err);
  assert.equal(cli(["set", "API_KEY"], "new").code, 8, "writes wait for a rotation"); assert.equal(cli(["rotate"]).code, 0);
  assert.equal(cli(["set", "API_KEY"], "new").code, 0); assert.equal(machine(["get", "API_KEY"]).stdout, "new");
  console.log("recovery ok");

  await page.go(WEB + "/"); await page.click("#login"); await page.has("#fingerprint"); await page.click("#rekey");
  const key2 = await page.text("#recovery"); const ask = (await page.text("#wanted")).split(", ").map(Number);
  assert.notEqual(key2, key, "a new recovery key");
  await page.type("#groups", ask.map((i) => key2.split("-")[i - 1]).join(" ")); await page.click("#saved"); await page.has("#replaced");
  const fingerprint2 = await page.text("#fingerprint"); assert.notEqual(fingerprint2, fingerprint);
  assert.equal(cli(["get", "API_KEY"]).code, 3, "the key replacement logs out every device");
  assert.equal(machine(["get", "API_KEY"]).stdout, "new", "machine devices keep working");
  await page.go(WEB + "/"); await page.click("#login"); assert.equal(await page.text("#fingerprint"), fingerprint2, "the passkey opens the new key");
  const third = cliLive(["login", "--name", "laptop3"]);
  const code4 = (await until("user code", () => third.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code4}`); await page.click("#login"); await page.has("#fingerprint"); await page.click("#show"); await page.click("#approve"); await page.has("#approved");
  await until("prompt", () => third.err.includes("from the browser: ")); third.stdin.write(fingerprint2 + "\n"); await until("login", () => third.code !== null);
  assert.equal(third.code, 0, third.err);
  assert.equal(cli(["get", "API_KEY"]).out, "new", "the secrets stay"); assert.equal(cli(["set", "API_KEY"], "newer").code, 0);
  assert.equal(machine(["get", "API_KEY"]).stdout, "newer");
  console.log("identity replacement ok");

  const db = ["s.db", "s.db-wal"].map((f) => join(dir, f)).filter(existsSync).map((f) => readFileSync(f, "latin1")).join("");
  assert.ok(!db.includes("s3cret") && !db.includes("API_KEY"), "the database holds no name or value");
  const unexpected = page.problems.filter((p) => !/status of (404|401)|missing at least one of the default algorithm/.test(p));
  assert.deepEqual(unexpected, [], "no CSP violation or exception");
  console.log("all ok");
} catch (e) {
  if (globalThis.page) console.error("page:", await page.js("document.querySelector('main')?.innerText").catch(() => ""), page.problems, await page.js("window.__last").catch(() => ""));
  throw e;
} finally {
  for (const c of children) c.kill();
  web.close(); await sleep(300); rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
}
