// Usage: node crates/web/e2e/run.mjs [BUNDLE]   (`cargo xtask test` runs it. By hand: after `cargo build` and `cargo xtask web --issuer http://localhost:18470 --web http://localhost:18300`)
import { spawn, spawnSync } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, extname, normalize } from "node:path";
import assert from "node:assert/strict";

const API = "http://localhost:18470", WEB = "http://localhost:18300";
const root = new URL("../../../", import.meta.url).pathname;
const dist = join(root, process.argv[2] ?? "target/web"), bin = (n) => join(root, "target/debug", n);
const temp = mkdtempSync(join(tmpdir(), "secrets-e2e-")), dir = mkdtempSync(join(temp, "main-"));
const children = [];
// Also after a crash that skips the `finally` below. A process that stays would keep the output open, and
// `cargo xtask test` would wait for it.
process.on("exit", () => { for (const c of children) c.kill("SIGKILL"); });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, f, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(10)) {
    const v = await Promise.resolve().then(f).catch(() => null);
    if (v) return v;
  }
  throw new Error("timeout: " + what);
}

const headers = Object.fromEntries(readFileSync(join(dist, "_headers"), "utf8").split("/.well-known/")[0].split("\n").filter((l) => l.startsWith("  "))
  .map((l) => { const i = l.indexOf(":"); return [l.slice(2, i), l.slice(i + 1).trim()]; }));
delete headers["Strict-Transport-Security"];
const types = { ".html": "text/html", ".js": "text/javascript", ".wasm": "application/wasm", ".json": "application/json", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain" };
let brand = null;
const branded = { "/brand.css": [":root {\n  --lime: #ffcc00;\n}\n", ".css"], "/brand/logo.svg": ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M0 0h1v1H0z"/></svg>', ".svg"] };
const web = createServer((req, res) => {
  const path = new URL(req.url, WEB).pathname;
  if (brand && path === "/config.json") branded[path] = [JSON.stringify({ ...JSON.parse(readFileSync(join(dist, "config.json"), "utf8")), brand }), ".json"];
  if (brand && branded[path]) { res.writeHead(200, { ...headers, "Content-Type": types[branded[path][1]] }); return res.end(branded[path][0]); }
  let p = join(dist, normalize(path));
  if (existsSync(p) && statSync(p).isDirectory()) p = join(p, "index.html");
  if (!p.startsWith(dist) || !existsSync(p)) { res.writeHead(404); return res.end(); }
  res.writeHead(200, { ...headers, "Content-Type": types[extname(p)] ?? "application/json" });
  res.end(readFileSync(p));
}).listen(18300, "localhost");

// The proxy in front of the server, as the edge Worker and the tunnel are: it sets the client address in X-Real-IP and
// replaces a value that the client sent. The server is reachable only through it. It is a process of its own, because
// spawnSync blocks this one.
const UPSTREAM = 18471;
const PROXY = `import { createServer, request } from "node:http";
createServer((req, res) => {
  const headers = { ...req.headers, "x-real-ip": req.socket.remoteAddress };
  const up = request({ host: "127.0.0.1", port: ${UPSTREAM}, method: req.method, path: req.url, headers }, (r) => { res.writeHead(r.statusCode, r.headers); r.pipe(res); });
  up.on("error", () => { res.writeHead(502); res.end(); });
  req.pipe(up);
}).listen(18470, "127.0.0.1");`;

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
  async answered(sel) { await this.has(sel); for (const c of still) c.kill("SIGCONT"); still.clear(); }
  async text(sel) { await this.has(sel); return until(sel + " text", () => this.js(`document.querySelector(${JSON.stringify(sel)})?.textContent`)); }
  async click(sel) { await until(sel + " enabled", () => this.js(`!!document.querySelector(${JSON.stringify(sel)}) && !document.querySelector(${JSON.stringify(sel)}).disabled`)); await this.js(`document.querySelector(${JSON.stringify(sel)}).click()`); }
  async confirm(sel) { await this.click(sel); await until(sel + " armed", () => this.js(`document.querySelector(${JSON.stringify(sel)}).textContent.endsWith("?")`)); await this.click(sel); await this.idle(); }
  idle() { return until("idle", () => this.js(`document.querySelector("main")?.ariaBusy === "false"`)); }
  async mark(list, text) { await until(text, () => this.js(`{const e=[...document.querySelectorAll(${JSON.stringify(list + " > *")})].find((r) => r.textContent.includes(${JSON.stringify(text)})); document.querySelectorAll("[data-at]").forEach((x) => x.removeAttribute("data-at")); e?.setAttribute("data-at", ""); !!e}`)); return "[data-at] "; }
  async enter(tap = false) { await until("ready", () => this.js(`!!document.querySelector("#login, #account")`)); if (await this.js(`!!document.querySelector("#login")`)) { await this.click("#login"); if (tap) await this.click("#tap"); } await this.has("#account"); await this.idle(); }
  async identity() { await this.go(WEB + "/#/account"); await this.enter(); return this.text("#fingerprint"); }
  async type(sel, v) { await this.has(sel); await this.js(`{const e=document.querySelector(${JSON.stringify(sel)}); e.value=${JSON.stringify(v)}; e.dispatchEvent(new Event("input",{bubbles:true}))}`); }
  async reload() { await this.js("window.__before = true"); await this.send("Page.reload"); await until("reload", () => this.js(`!window.__before && !!document.querySelector("main")`)); }
  async go(url) { await this.send("Page.bringToFront"); await this.send("Page.navigate", { url }); await until("load " + url, () => this.js(`location.href === ${JSON.stringify(url)} && !!document.querySelector("main")`)); }
}

function cli(args, input = "") {
  const r = spawnSync(bin("secrets-chad"), args, { input, encoding: "utf8", cwd: dir, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "cfg"), SECRETS_HOST: WEB } });
  return { code: r.status, out: r.stdout, err: r.stderr };
}
// A poll of the CLI during an approval can give the approval a 409, and here the CLI polls fast. So it stands still from
// its last line until the page has an answer.
const still = new Set(), ASKED = "device fingerprint. Waiting...";
function cliLive(args, cwd = dir, env = {}) {
  const c = spawn(bin("secrets-chad"), args, { cwd, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "cfg"), SECRETS_HOST: WEB, SECRETS_TEST_CLOCK_SPEED: "20", ...env } });
  const s = { err: "", out: "", code: null, stdin: c.stdin }; c.stderr.on("data", (d) => { const before = s.err; s.err += d; if (!before.includes(ASKED) && s.err.includes(ASKED)) { c.kill("SIGSTOP"); still.add(c); } }); c.stdout.on("data", (d) => (s.out += d)); c.on("exit", (x) => (s.code = x)); children.push(c); return s;
}

let recoveryKey = "", newPage;
const AUTHENTICATOR = { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, hasPrf: true, isUserVerified: true, automaticPresenceSimulation: true };
const SPY = `for (const n of ["create","get"]) { const f = CredentialsContainer.prototype[n]; CredentialsContainer.prototype[n] = function (o) { if (n === "get") window.__gets = (window.__gets ?? 0) + 1; return f.call(this, o).then((r) => { window.__last = n + " ok prf=" + !!r?.getClientExtensionResults()?.prf?.results; return r; }, (e) => { window.__last = n + " " + e.name + ": " + e.message; throw e; }); }; }`;
async function screens(page, admin) {
  const texts = (sel) => page.js(`[...document.querySelectorAll(${JSON.stringify(sel)})].map((e) => e.textContent)`);
  const bob = await newPage();
  await page.go(WEB + "/#/account"); await page.enter(); assert.ok((await page.text("#invites-card h2")).includes("Invite people to this server")); await page.type("#invite-email", "Bob@Example.com"); await page.click("#invite"); const link = await page.text("#invite-link code"); await page.mark("#invites", "bob@example.com"); await page.idle();
  assert.ok(link.startsWith(WEB + "/signup?invite=")); assert.ok((await page.text("#invite-sent")).includes("sends no mail"));
  await page.type("#invite-email", "bob@example.com"); await page.click("#invite");
  await until("second link", async () => (await page.js("document.querySelectorAll('#invites li').length")) === 2 && (await page.text("#invite-link code")) !== link); await page.idle();
  const cancelled = await page.text("#invite-link code");
  for (const [l, works] of [[link, true], [cancelled, true]]) assert.equal((await fetch(`${API}/v1/auth/invites/${l.split("=")[1]}`)).ok, works);
  await page.confirm("#invites li:last-child button"); await until("one invite", async () => (await page.js("document.querySelectorAll('#invites li').length")) === 1); await page.idle();
  const open = await Promise.all([link, cancelled].map(async (l) => [l, (await fetch(`${API}/v1/auth/invites/${l.split("=")[1]}`)).ok]));
  assert.equal(open.filter(([, ok]) => ok).length, 1, "one link stays open");
  await bob.go(open.find(([, ok]) => ok)[0]); await bob.type("#new-name", "Bob"); await bob.click("#signup");
  const bobKey = (await bob.has("#recovery"), await bob.js(`document.querySelector("#recovery").dataset.key`));
  await bob.type("#confirm-key", bobKey); await bob.click("#saved"); await bob.has("#done");
  const bobPrint = await bob.identity();
  await bob.go(WEB + "/#/account"); await bob.enter(); await bob.has("#passkeys li"); await bob.idle(); assert.ok(!(await bob.js("!!document.querySelector('#invites-card')")), "only admins invite");
  const written = open.find(([, ok]) => ok)[0] === link ? "Bob@example.com" : "bob@example.com";
  assert.equal(await bob.text("#email"), written, "the address of the invite that stayed open, as the admin wrote it"); assert.equal(await bob.text("#name"), "Bob");
  await bob.has("#email-admin"); assert.ok(!(await bob.js("!!document.querySelector('#new-email')")), "without mail, only an admin changes an address");
  console.log("invites ok");

  await page.go(WEB + "/"); await page.enter(); await page.has(".tile"); assert.ok((await page.text(".tile")).includes("shop"));
  await page.click("#new-project"); await page.type("#project-name", "web-made"); await page.type("#project-env", "dev"); await page.click("#create-project");
  assert.equal(await until("title", async () => (await page.text("#project-title")) || null), "web-made"); await page.has("#add-secret");
  const add = async (name, value) => { await page.click("#add-secret"); await page.type("#secret-name", name); await page.type("#secret-value", value); await page.click("#save-secret"); await page.has("#add-secret"); await page.idle(); };
  await add("WEB_TOKEN", "hidden-from-server"); await add("OTHER", "line one\nline two");
  await page.click((await page.mark("#secrets", "WEB_TOKEN")) + ".copy");
  await until("copied", async () => (await page.text("[data-at] .copy")) === "Copied");
  assert.equal(cli(["-p", "web-made", "-e", "dev", "get", "WEB_TOKEN"]).out, "hidden-from-server", "the CLI reads what the browser wrote");
  assert.equal(cli(["-p", "web-made", "-e", "dev", "get", "OTHER"]).out, "line one\nline two");
  assert.equal(cli(["-p", "web-made", "-e", "dev", "set", "WEB_TOKEN"], "from-cli").code, 0);
  await page.reload(); await page.has("#secrets li");
  assert.ok(!(await page.text("#secrets")).includes("from-cli"), "values stay hidden");
  let row = await page.mark("#secrets", "WEB_TOKEN"); await page.click(row + ".reveal");
  assert.equal(await page.text(row + ".value"), "from-cli"); await page.js("window.dispatchEvent(new Event('blur'))");
  await until("hidden", async () => !(await page.text("#secrets")).includes("from-cli"));
  row = await page.mark("#secrets", "WEB_TOKEN"); await page.click(row + ".edit"); assert.equal(await page.js("document.querySelector('#secret-value').value"), "from-cli");
  await page.type("#secret-value", "edited"); await page.click("#save-secret"); await page.has("#add-secret"); await page.idle();
  row = await page.mark("#secrets", "WEB_TOKEN"); await page.click(row + ".history"); await page.has("#history");
  assert.deepEqual((await texts("#history li .soft")).map((t) => t.split(" ")[0]), ["v3", "v2", "v1"]);
  row = await page.mark("#history .rows", "v1 "); await page.confirm(row + ".restore"); await until("closed", async () => !(await page.js("!!document.querySelector('#history')")));
  assert.equal(cli(["-p", "web-made", "-e", "dev", "get", "WEB_TOKEN"]).out, "hidden-from-server", "restored");
  row = await page.mark("#secrets", "OTHER"); await page.confirm(row + ".delete"); await until("deleted", async () => (await texts("#secrets strong")).join() === "WEB_TOKEN");
  const asked = cliLive(["-p", "web-made", "-e", "dev", "request", "FIRST_ONE", "SECOND_ONE"]);
  const askLink = (await until("request link", () => asked.out.match(/http\S+/)))[0];
  assert.ok(askLink.startsWith(WEB + "/#/p/") && askLink.endsWith("add=FIRST_ONE,SECOND_ONE"), askLink);
  await page.go(askLink); await page.reload();
  for (const [name, value] of [["FIRST_ONE", "1st"], ["SECOND_ONE", "2nd"]]) {
    await until("asks for " + name, () => page.js(`document.querySelector("#secret-name")?.value === "${name}"`));
    await page.type("#secret-value", value); await page.click("#save-secret"); await page.idle();
  }
  await until("request done", () => asked.code !== null); assert.equal(asked.code, 0, asked.err);
  assert.equal(cli(["-p", "web-made", "-e", "dev", "get", "SECOND_ONE"]).out, "2nd");
  for (const n of ["FIRST_ONE", "SECOND_ONE"]) assert.equal(cli(["-p", "web-made", "-e", "dev", "rm", n]).code, 0);
  console.log("requested secrets ok");
  const pick = (sel, v) => page.js(`{const s=document.querySelector(${JSON.stringify(sel)}); s.value=${JSON.stringify(v)}; s.dispatchEvent(new Event("change",{bubbles:true}))}`);
  const typed = () => page.js(`document.querySelector("#secret-value").value`);
  await page.go(askLink.replace(/[?&]add=.*$/, "")); await page.reload(); await page.has("#add-secret"); await page.idle();
  await page.click("#add-secret"); await page.type("#secret-name", "SIGNER");
  await page.click("#generate"); assert.match(await typed(), /^[A-Za-z0-9]{32}$/, "a password by default");
  await pick("#gen-kind", "url"); await page.has("#gen-url"); await page.click("#generate");
  assert.ok(!(await page.js(`document.querySelector(".generate p").hidden`)), "a missing template is an error");
  await page.type("#gen-url", "postgres://app@db.example.com/shop"); await page.click("#generate");
  assert.match(await typed(), /^postgres:\/\/app:[A-Za-z0-9]{32}@db\.example\.com\/shop$/);
  await pick("#gen-kind", "ed25519"); await page.has("#gen-format"); await page.click("#generate"); await page.has("#gen-public");
  assert.ok((await typed()).startsWith("-----BEGIN PRIVATE KEY-----"));
  await page.click("#save-secret"); await page.has("#add-secret"); await page.idle();
  assert.ok(cli(["-p", "web-made", "-e", "dev", "get", "SIGNER_PUBLIC"]).out.startsWith("-----BEGIN PUBLIC KEY-----"), "the public half is saved");
  assert.ok(cli(["-p", "web-made", "-e", "dev", "get", "SIGNER"]).out.startsWith("-----BEGIN PRIVATE KEY-----"));
  for (const n of ["SIGNER", "SIGNER_PUBLIC"]) assert.equal(cli(["-p", "web-made", "-e", "dev", "rm", n]).code, 0);
  console.log("generated secrets ok");
  const items = () => page.js(`[...document.querySelectorAll("#list-items .list-text")].map((e) => e.value)`);
  const item = (i, v) => page.js(`{const e=document.querySelectorAll("#list-items .list-text")[${i}]; e.value=${JSON.stringify(v)}; e.dispatchEvent(new Event("input",{bubbles:true}))}`);
  const read = (name) => JSON.parse(cli(["-p", "web-made", "-e", "dev", "get", name, "--json"]).out);
  await page.click("#add-secret"); await page.type("#secret-name", "HOSTS"); await pick("#secret-type", "list"); await page.has("#list-items");
  assert.ok(!(await page.js(`!!document.querySelector("#generate")`)), "the generator makes strings only");
  await page.click("#add-item"); await page.click("#add-item"); await item(0, "a.example.com"); await item(1, "b \"quoted\"");
  await page.click("#save-secret"); await page.has("#add-secret"); await page.idle();
  assert.deepEqual(read("HOSTS"), { name: "HOSTS", type: "list", value: ["a.example.com", "b \"quoted\""] }, "the CLI reads a list");
  assert.ok((await page.text(await page.mark("#secrets", "HOSTS"))).includes("List"), "the row shows the type");
  assert.equal(cli(["-p", "web-made", "-e", "dev", "set", "HOSTS", "--type", "list"], "x.example.com\ny.example.com\n").code, 0);
  await page.reload(); await page.has("#secrets li"); await page.idle();
  row = await page.mark("#secrets", "HOSTS"); await page.click(row + ".edit"); await page.has("#list-items .list-text");
  assert.deepEqual(await items(), ["x.example.com", "y.example.com"]);
  await page.click("#list-items .list-item:last-of-type .up"); assert.deepEqual(await items(), ["y.example.com", "x.example.com"]);
  await page.click("#list-items .list-item .remove"); await page.click("#add-item"); await item(1, "z.example.com");
  await page.click("#save-secret"); await page.has("#add-secret"); await page.idle();
  assert.deepEqual(read("HOSTS").value, ["x.example.com", "z.example.com"], "an edited list");
  await page.click("#add-secret"); await page.type("#secret-name", "CONF"); await pick("#secret-type", "json");
  await page.type("#secret-value", "{\"region\": eu}"); await page.click("#save-secret");
  assert.match(await page.text("#secret-invalid"), /not valid JSON/); assert.ok(await page.js(`!!document.querySelector("#save-secret")`), "the editor stays open");
  await page.type("#secret-value", "{\"region\": \"eu\", \"retries\": [1, 2]}"); await page.click("#save-secret"); await page.has("#add-secret"); await page.idle();
  assert.deepEqual(read("CONF"), { name: "CONF", type: "json", value: { region: "eu", retries: [1, 2] } }, "the CLI reads a JSON value");
  assert.equal(cli(["-p", "web-made", "-e", "dev", "set", "CONF", "--type", "json"], "[true, 3]").code, 0);
  await page.reload(); await page.has("#secrets li"); await page.idle();
  row = await page.mark("#secrets", "CONF"); assert.ok((await page.text(row + ".name")).includes("JSON"));
  await page.click(row + ".edit"); assert.equal(await page.js(`document.querySelector("#secret-type").value`), "json");
  assert.equal(await typed(), "[true, 3]"); await pick("#secret-type", "list"); assert.deepEqual(await items(), ["true", "3"]);
  await page.click("#save-secret"); await page.has("#add-secret"); await page.idle();
  assert.deepEqual(read("CONF"), { name: "CONF", type: "list", value: [true, 3] }, "unedited items keep their JSON type");
  for (const n of ["HOSTS", "CONF"]) assert.equal(cli(["-p", "web-made", "-e", "dev", "rm", n]).code, 0);
  console.log("typed secrets ok");
  console.log("secret screens ok");

  const base = page.base = (await page.js("location.hash")).replace(/secrets.*$/, ""), tab = async (p, t) => { await p.go(`${WEB}/${base}${t}`); await p.enter(); await p.idle(); };
  await tab(page, "people"); assert.ok((await page.text(".panel h3")).includes("Add member"));
  await page.type("#share-email", "nobody@example.com"); await page.click("#share-look");
  assert.ok((await page.text("#share-missing")).startsWith("No account with the address nobody@example.com on this server.")); await page.has("#share-invite");
  // Bob's key set as from before X-Wing: the share seals bob's key with x25519. Then bob's X-Wing key comes back, as a
  // current client publishes it, and the owner re-wraps.
  const sql = (q) => { const r = spawnSync("sqlite3", [join(dir, "s.db"), q], { encoding: "utf8" }); assert.equal(r.status, 0, r.stderr); return r.stdout.trim(); };
  const x25519 = () => Number(sql("SELECT count(*) FROM wraps WHERE suite = 'x25519';"));
  assert.equal(x25519(), 0, "every wrap is xwing before");
  sql("CREATE TABLE e2e_xwing AS SELECT fpr, xwing FROM public_keys WHERE fpr = (SELECT fpr FROM profiles WHERE lower(email) = 'bob@example.com'); UPDATE public_keys SET xwing = NULL WHERE fpr IN (SELECT fpr FROM e2e_xwing);");
  await page.type("#share-email", "BOB@example.com"); await page.click("#share-look");
  assert.equal(await page.text("#share-person"), `Bob (${written})`);
  assert.equal(await page.text("#share-fingerprint"), bobPrint, "the fingerprint bob sees"); await page.click("#share"); await page.mark("#people", written); await page.idle();
  assert.ok(x25519() > 0, "the share made x25519 wraps"); assert.ok(!(await page.js("!!document.querySelector('#rewrap')")), "nothing to re-wrap while bob has no X-Wing key");
  assert.ok(cli(["-p", "web-made", "-e", "dev", "rotate", "--yes"]).code === 0); const old = x25519();
  sql("UPDATE public_keys SET xwing = (SELECT xwing FROM e2e_xwing) WHERE fpr IN (SELECT fpr FROM e2e_xwing); DROP TABLE e2e_xwing;");
  await page.reload(); await page.has("#rewrap"); await page.idle();
  assert.ok((await page.text("#rewrap")).startsWith(`${old} key wraps of earlier keys of this project need post-quantum protection`), await page.text("#rewrap"));
  await page.click("#rewrap-go"); await page.idle();
  assert.equal(await page.text("#rewrapped"), `${old} key wraps now use X-Wing.`); assert.equal(x25519(), 0, "every wrap is xwing after");
  assert.ok(!(await page.js("!!document.querySelector('#rewrap')")), "the notice goes away");
  console.log("rewrap ok");
  await bob.go(WEB + "/"); await bob.enter(); await bob.click(".tile"); await bob.has("#secrets li"); assert.equal(await bob.text("#role"), "writer"); assert.ok(!(await bob.js("!!document.querySelector('#rewrap')")), "only owners see the re-wrap");
  row = await bob.mark("#secrets", "WEB_TOKEN"); await bob.click(row + ".reveal"); assert.equal(await bob.text(row + ".value"), "hidden-from-server");
  await bob.click(row + ".edit"); await bob.type("#secret-value", "bob wrote"); await bob.click("#save-secret"); await bob.has("#add-secret"); await bob.idle();
  await bob.click(await bob.mark("#secrets", "WEB_TOKEN") + ".history"); await bob.has("#history"); assert.equal((await bob.js("document.querySelectorAll('#history li').length")), 6, "the rotation before the re-wrap wrote a version");
  await tab(bob, "audit"); assert.ok((await bob.text("main")).includes("Only owners"));
  await tab(page, "people"); row = await page.mark("#people", written);
  await page.js(`{const e=document.querySelector("[data-at] select"); e.value="reader"; e.dispatchEvent(new Event("change",{bubbles:true}))}`); await page.idle();
  await tab(bob, "secrets"); await bob.reload(); await bob.has("#secrets li"); assert.equal(await bob.text("#role"), "reader"); assert.ok(!(await bob.js("!!document.querySelector('#add-secret, .edit')")), "a reader cannot write");
  await tab(page, "settings"); await page.type("#env-name", "staging"); await page.click("#create-env"); await page.mark("#environments", "staging"); await page.idle();
  row = await page.mark("#environments", "staging"); await page.confirm(row + ".delete-env"); await until("env deleted", async () => !(await page.text("#environments")).includes("staging"));
  row = await page.mark("#environments", "dev"); await page.confirm(row + ".rotate"); await until("rotated", async () => (await page.text("#environments")).includes("key 3"));
  await page.type("#rename-project", "renamed"); await page.click("#rename"); await until("renamed", async () => (await page.text("#project-title")) === "renamed"); await page.idle();
  await tab(page, "people"); await page.mark("#people", written);
  await page.js(`{const e=document.querySelector("[data-at] select"); e.value="owner"; e.dispatchEvent(new Event("change",{bubbles:true}))}`); await page.idle();
  const enrolled = async (who, name) => {
    const at = mkdtempSync(join(temp, "machine-")), run = cliLive(["machine", "create", name, "--out", "m.key"], at);
    const code = (await until(name + " code", () => run.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
    await who.go(`${WEB}/device?user_code=${code}`); await who.enter(); await who.click("#show"); await who.has("#choose");
    await who.js(`{const e=document.querySelector("#device-project"); e.value=[...e.options].find((o) => o.textContent === "renamed").value; e.dispatchEvent(new Event("change",{bubbles:true}))}`);
    await who.click("#device-envs li input"); await who.click("#approve"); await who.answered("#approved"); assert.ok(!(await who.text("main")).includes("identity fingerprint"), "a machine asks for no identity fingerprint"); await until(name, () => run.code !== null); assert.equal(run.code, 0, run.err);
    return () => spawnSync(bin("secrets-chad"), ["get", "WEB_TOKEN", "-e", "renamed/dev"], { encoding: "utf8", cwd: at, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(at, "c"), SECRETS_DEVICE: readFileSync(join(at, "m.key"), "utf8") } });
  };
  const bobs = await enrolled(bob, "bobs-server"), shared = await enrolled(bob, "shared-ci"), janes = await enrolled(page, "janes-server");
  for (const m of [bobs, shared, janes]) assert.equal(m().stdout, "bob wrote");
  const refused = cli(["-p", "renamed", "--yes", "unshare", "bob@example.com"]); assert.equal(refused.code, 2, refused.err); assert.ok(refused.err.includes("bobs-server, shared-ci") && !refused.err.includes("janes-server"), refused.err);
  await tab(page, "people"); row = await page.mark("#people", written); await page.click(row + ".remove-member"); await page.has("#removal-machines li");
  const checked = () => page.js(`[...document.querySelectorAll("#removal-machines li")].filter((r) => r.querySelector("input").checked).map((r) => r.querySelector("strong").textContent)`);
  assert.deepEqual(await checked(), ["bobs-server", "shared-ci"], "the machines that bob approved");
  await page.click("#check-all"); await until("all", async () => (await checked()).length === 3); await page.click("#check-none"); await until("none", async () => (await checked()).length === 0);
  await page.click("#keep-member"); await until("panel closed", () => page.js("!document.querySelector('#removal')"));
  await page.click((await page.mark("#people", written)) + ".remove-member"); await page.click((await page.mark("#removal-machines", "shared-ci")) + "input"); assert.deepEqual(await checked(), ["bobs-server"]);
  await page.confirm("#removal .coral"); await until("removed", async () => !(await page.text("#people")).includes(written)); await until("panel closed", () => page.js("!document.querySelector('#removal')"));
  assert.notEqual(bobs().status, 0); for (const m of [shared, janes]) assert.equal(m().stdout, "bob wrote", m().stderr);
  await bob.go(WEB + "/#/"); await bob.reload(); await until("no project", async () => (await bob.text("main")).includes("You have no projects yet"));
  assert.ok(!(await bob.js("!!document.querySelector('#new-project')")) && (await bob.text("main")).includes("Ask an owner"), "only admins create projects");
  await tab(page, "audit"); await page.has("#audit .row"); const rows = (await texts("#audit .row")).join("\n");
  for (const t of ["Removed a member", `Bob (${written})`, "Wrote WEB_TOKEN in dev", "Read"]) assert.ok(rows.includes(t), t);
  await tab(page, "log"); await page.has("#log .row"); assert.ok((await texts("#log .row")).join().includes(`Added Bob (${written}) as writer with identity ` + bobPrint));
  await tab(page, "machines"); await page.mark("#machines", "shared-ci"); assert.ok((await page.text("[data-at]")).includes(`Approved by Bob (${written}) no longer an owner`), await page.text("[data-at]"));
  await page.mark("#machines", "janes-server"); assert.ok(!(await page.text("[data-at]")).includes("no longer")); assert.ok(!(await page.text("#machines")).includes("bobs-server"));
  for (const m of ["shared-ci", "janes-server"]) { await page.confirm((await page.mark("#machines", m)) + ".revoke-machine"); await until(m + " revoked", () => page.js(`!document.querySelector("#machines").textContent.includes(${JSON.stringify(m)})`)); }
  assert.ok((await page.text("main")).includes("No machine can read this project")); assert.ok((await page.text(".copyable")).includes("machine create my-server --host " + WEB));
  await page.go(WEB + "/"); await page.enter(); await page.js(`[...document.querySelectorAll(".tile")].find((t) => t.textContent.includes("shop")).click()`); await page.has("#secrets li");
  await page.js(`window.__title = document.querySelector("#project-title")`);
  await page.go(`${WEB}/${(await page.js("location.hash")).replace(/secrets$/, "machines")}`); await page.mark("#machines", "production");
  assert.ok(await page.js(`window.__title === document.querySelector("#project-title") && window.__title.isConnected && window.__title.textContent.length > 0`), "the title stays when the tab changes");
  console.log("project screens ok");

  await page.go(WEB + "/#/account"); await page.enter(); await page.click("#new-recovery"); recoveryKey = ((await page.has("#recovery"), await page.js(`document.querySelector("#recovery").dataset.key`)));
  await page.type("#confirm-key", recoveryKey); await page.click("#saved"); await page.has("#recovery-changed"); await page.idle();
  const { authenticatorId: second } = await page.send("WebAuthn.addVirtualAuthenticator", { options: { ...AUTHENTICATOR, transport: "usb" } });
  await page.click("#add-passkey"); await until("two passkeys", async () => (await page.js("document.querySelectorAll('#passkeys li').length")) === 2); await page.idle();
  await page.confirm("#passkeys button"); await until("one passkey", async () => (await page.js("document.querySelectorAll('#passkeys li').length")) === 1);
  await page.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: second });
  assert.deepEqual(bob.problems.filter((p) => !/status of (404|401)|missing at least one/.test(p)), [], "no problem in the other browser");
  await page.has("#sessions li"); assert.ok((await page.text("#sessions")).includes("this browser"), "the session list");
  assert.ok((await page.text("#passkeys")).includes("this login"), "the passkey of this session");
  console.log("account screens ok");

  await page.click("#export"); await page.has("#download-data"); await page.idle();
  const data = decodeURIComponent(await page.js(`document.querySelector("#download-data").href`));
  const exported = JSON.parse(data.slice(data.indexOf(",") + 1));
  assert.equal(exported.profile.email, "jane@example.com"); assert.equal(exported.format, "secretschad-account-export/2");
  assert.ok(exported.projects.some((p) => p.name === "renamed" && p.role === "owner"), data);
  for (const absent of ["hidden-from-server", "WEB_TOKEN", "public_key", "sealed"]) assert.ok(!data.includes(absent), absent);
  assert.ok((await page.text("#delete-blocked")).includes("renamed"), "the only owner of a project cannot delete the account");
  const dry = cliLive(["project", "delete", "renamed", "--dry-run"]); await until("dry run", () => dry.code !== null); assert.equal(dry.code, 0, dry.err); assert.ok(dry.out.trim().endsWith(`${base}settings`), dry.out);
  await page.go(`${WEB}/${base}settings`); await page.enter(); await page.idle(); await page.type("#delete-project-name", "renamed"); await page.click("#delete-project-panel .coral");
  await until("armed", () => page.js(`document.querySelector("#delete-project-panel .coral").textContent.endsWith("?")`)); await page.click("#delete-project-panel .coral");
  await until("project deleted or asked", () => page.js(`location.hash === "#/" || !!document.querySelector("#tap")`)); if (await page.js(`!!document.querySelector("#tap")`)) await page.click("#tap");
  await until("project list", () => page.js(`location.hash === "#/" && !!document.querySelector(".tile")`)); await page.idle();
  assert.ok(!(await page.text("main")).includes("renamed"), "the deleted project is gone from the list");
  await page.go(WEB + "/#/account"); await page.enter(); await page.idle(); await until("only shop blocks", async () => { const t = await page.text("#delete-blocked"); return t.includes("shop") && !t.includes("renamed"); });
  const blocked = cli(["account", "delete"], "jane@example.com\n"); assert.equal(blocked.code, 1, blocked.err); assert.ok(blocked.err.includes("only owner of these projects"), blocked.err);
  await bob.go(WEB + "/#/account"); await bob.enter(); await bob.has("#delete-confirm"); await bob.idle(); assert.equal(await bob.text("#delete-projects"), "0");
  await bob.type("#delete-confirm", "BOB@example.com"); await bob.click("#delete-card .coral");
  await until("armed", () => bob.js(`document.querySelector("#delete-card .coral").textContent.endsWith("?")`)); await bob.click("#delete-card .coral");
  await until("deleted or asked", () => bob.js(`!!document.querySelector("#login, #tap")`)); if (await bob.js(`!!document.querySelector("#tap")`)) await bob.click("#tap");
  await bob.has("#login"); assert.ok((await bob.text("#message")).includes("deleted"));
  const users = JSON.parse(admin("users", "--json").stdout); assert.ok(!users.some((u) => (u.email ?? "").toLowerCase() === "bob@example.com") && users.length > 0, "the address is free");
  console.log("export and deletion ok");
}

try {
  const config = join(dir, "server.toml");
  writeFileSync(config, `public_listen = "127.0.0.1:${UPSTREAM}"\nclient_ip_header = "X-Real-IP"\ndatabase = "sqlite://${join(dir, "s.db")}"\nissuer = "${API}"\nweb_origins = ["${WEB}"]\n[rate_limits]\nauth_per_minute = 1000\n[limits]\ncreate_projects = "admins"\n`);
  children.push(spawn(bin("secrets-server"), ["--config", config], { stdio: "inherit" }));
  children.push(spawn(process.execPath, ["--input-type=module", "-e", PROXY], { stdio: "inherit" }));
  await until("server", async () => (await fetch(API + "/healthz")).ok);
  const admin = (...args) => spawnSync(bin("secrets-server"), ["--config", config, "admin", ...args], { encoding: "utf8" });
  const printed = admin("invite", "jane@example.com", "--admin").stdout;
  const invite = printed.split("\n")[0];
  assert.ok(invite.startsWith(WEB + "/signup?invite=") && printed.includes("for jane@example.com: send it"), printed);
  assert.equal(admin("invite", "nope").status, 2, "not an address");
  const test = admin("mail-test", "jane@example.com"); assert.equal(test.status, 1); assert.ok(test.stderr.includes("sends no mail"), test.stderr);
  const direct = await fetch(`http://127.0.0.1:${UPSTREAM}/v1/auth/login/start`, { method: "POST", headers: { "content-type": "application/json" }, body: "{}" });
  assert.deepEqual([direct.status, await direct.json()], [400, { error: "client_ip_missing" }], "a request that passed no proxy");
  const served = await (await fetch(API + "/.well-known/secrets-server")).json();
  assert.deepEqual(await (await fetch(WEB + "/.well-known/secrets-server")).json(), served, "same discovery document at both origins");

  const chrome = spawn(process.env.CHROMIUM ?? "chromium", ["--headless=new", "--remote-debugging-port=0", "--no-first-run", `--user-data-dir=${join(dir, "chrome")}`, "about:blank"], { stdio: "ignore" });
  children.push(chrome);
  const port = await until("devtools", () => readFileSync(join(dir, "chrome/DevToolsActivePort"), "utf8").split("\n")[0]);
  const browser = await until("browser", async () => (await (await fetch(`http://127.0.0.1:${port}/json/version`)).json()).webSocketDebuggerUrl);
  const bws = new WebSocket(browser); await new Promise((r) => (bws.onopen = r)); const root0 = new Page(bws);
  newPage = async () => {
    const { browserContextId } = await root0.send("Target.createBrowserContext");
    const { targetId } = await root0.send("Target.createTarget", { url: "about:blank", browserContextId });
    const ws = new WebSocket(`ws://127.0.0.1:${port}/devtools/page/${targetId}`); await new Promise((r) => (ws.onopen = r));
    const page = new Page(ws);
    for (const d of ["Page", "Runtime", "Log", "WebAuthn"]) await page.send(d + ".enable");
    await page.send("Emulation.setFocusEmulationEnabled", { enabled: true });
    page.auth = (await page.send("WebAuthn.addVirtualAuthenticator", { options: AUTHENTICATOR })).authenticatorId;
    await page.send("Page.addScriptToEvaluateOnNewDocument", { source: SPY });
    return page;
  };
  const look = (p) => p.js(`({ title: document.title, mark: document.querySelector("#wordmark")?.textContent, logo: document.querySelector(".brand img")?.getAttribute("src") ?? null, lime: getComputedStyle(document.documentElement).getPropertyValue("--lime").trim(), sheets: [...document.styleSheets].map((s) => new URL(s.href).pathname) })`);
  const plain = await newPage(); await plain.go(WEB + "/"); await until("wordmark", async () => (await look(plain)).mark);
  assert.deepEqual(await look(plain), { title: "secretschad", mark: "secretschad.", logo: null, lime: "#d5f33d", sheets: ["/style.css"] });
  brand = { name: "Example Vault", dot: false, logo: "/brand/logo.svg", css: true };
  const own = await newPage(); await own.go(WEB + "/"); await until("brand", async () => (await look(own)).lime === "#ffcc00");
  assert.deepEqual(await look(own), { title: "Example Vault", mark: "Example Vault", logo: "/brand/logo.svg", lime: "#ffcc00", sheets: ["/style.css", "/brand.css"] });
  await until("logo loaded", () => own.js(`document.querySelector(".brand img").naturalWidth > 0`));
  brand = { name: "<b>bad</b>" }; await own.reload(); await until("fallback", async () => (await look(own)).mark === "secretschad.");
  brand = null;
  assert.deepEqual([...plain.problems, ...own.problems], [], "no missing file, CSP violation or exception");
  console.log("brand ok");
  await plain.send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 3, mobile: true });
  await plain.go(WEB + "/"); await plain.has("#login");
  assert.ok(await plain.js(`{const b = document.querySelector("#login").getBoundingClientRect(), s = document.querySelector(".split").getBoundingClientRect(); b.bottom <= innerHeight && s.bottom <= innerHeight}`), "on a phone the whole login card, lock included, fits on the screen");
  if (process.env.E2E_SHOTS) writeFileSync(join(process.env.E2E_SHOTS, "login-390x844.png"), Buffer.from((await plain.send("Page.captureScreenshot")).data, "base64"));
  await plain.send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  await plain.go(WEB + "/"); await plain.has("#login");
  if (process.env.E2E_SHOTS) writeFileSync(join(process.env.E2E_SHOTS, "login-1280x800.png"), Buffer.from((await plain.send("Page.captureScreenshot")).data, "base64"));
  await plain.send("Emulation.clearDeviceMetricsOverride");
  await plain.go(WEB + "/signup"); await plain.has("#signup-closed");
  assert.ok((await plain.text("#signup-closed")).includes("invite only"), "an invite-only server says so on the signup page");
  const page = (globalThis.page = await newPage()), auth = page.auth;
  await page.go(invite);
  await page.type("#new-name", "Jane Doe"); await page.click("#signup");
  const key = ((await page.has("#recovery"), await page.js(`document.querySelector("#recovery").dataset.key`)));
  assert.match(key, /^([0-9A-HJKMNP-TV-Z]{4}-){13}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.equal(await page.js(`document.querySelectorAll("#recovery li").length`), 14, "the key shows as 14 numbered groups");
  assert.ok(decodeURIComponent(await page.js(`document.querySelector("#download-key").href`)).includes(key), "the download holds the key");
  await page.type("#confirm-key", key.slice(0, 20)); await page.click("#saved");
  await until("too short", async () => (await page.text("#message")).includes("too short"));
  const typo = (key[0] === "2" ? "3" : "2") + key.slice(1);
  await page.type("#confirm-key", typo); await page.click("#saved");
  await until("typo", async () => (await page.text("#message")).includes("typo"));
  const loose = key.toLowerCase().replaceAll("-", " ").replaceAll("0", "o").replaceAll("1", "l");
  await page.type("#confirm-key", loose); await page.click("#saved"); await page.has("#done");
  let fingerprint = await page.identity();
  await page.go(WEB + "/"); await page.enter();
  assert.equal(await page.js(`document.querySelector("main").innerText.includes("You have no projects yet")`), true, "the session survives a reload");
  await page.go(WEB + "/#/account"); await page.click("#logout"); await page.has("#login");
  assert.equal(await page.js("vault.load()"), null, "logout forgets the key");
  await page.click("#login"); await page.has("#account"); assert.ok(!(await page.js(`!!document.querySelector("#tap")`)), "one passkey prompt");
  assert.equal(await page.identity(), fingerprint, "same identity after a new login"); await page.click("#logout"); await page.has("#login");
  await page.js("localStorage.clear()"); const gets = (await page.js("window.__gets")) ?? 0; await page.click("#login"); await page.has("#account"); assert.equal(await page.identity(), fingerprint);
  assert.equal(await page.js("window.__gets"), gets + 1, "one prompt in a new browser");
  console.log("signup ok");

  assert.equal(await page.js(`!!document.querySelector("#recovery-upgrade")`), false, "a signup sends the composite verifier");
  const old = spawnSync("sqlite3", [join(dir, "s.db"), "UPDATE auth_recovery_keys SET mldsa = NULL, mldsa_added = NULL;"], { encoding: "utf8" });
  assert.equal(old.status, 0, old.stderr);
  await page.go(WEB + "/#/account"); await page.reload(); await page.enter(); await page.has("#recovery-upgrade");
  await page.type("#recovery-upgrade-key", key.replaceAll("-", " ").toLowerCase()); await page.click("#recovery-upgrade-go");
  await page.has("#recovery-upgraded"); await until("composite", () => page.js(`!document.querySelector("#recovery-upgrade")`));
  console.log("recovery key upgrade ok");


  const login = cliLive(["login", "--name", "laptop", "--yes"]);
  const code = (await until("user code", () => login.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  const device = login.err.match(/Device fingerprint: (\S+)/)[1];
  await page.go(`${WEB}/device?user_code=${code}`); await page.enter();
  assert.equal(await page.js("document.querySelector('#code').value"), code);
  await page.click("#show");
  assert.equal(await page.text("#device-fingerprint"), device); assert.equal(await page.text("#device-name"), "laptop");
  assert.equal(await page.text("#device-scope"), "your full account");
  assert.ok(["127.0.0.1", "::1"].includes(await page.text("#device-ip")), "the address of the request");
  await page.click("#approve"); await page.answered("#approved"); assert.ok((await page.text("#identity-fingerprint")).includes(fingerprint), "the account identity fingerprint to type");
  const asked = (n) => until("fingerprint prompt " + n, () => login.err.split("from the browser: ").length > n);
  await asked(1); login.stdin.write("yes\n"); await asked(2); login.stdin.write(fingerprint.toLowerCase() + "\n");
  await until("cli login", () => login.code !== null); assert.equal(login.code, 0, login.err);

  const wrong = cliLive(["--yes", "login", "--name", "other"]);
  const code0 = (await until("user code", () => wrong.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code0}`); await page.enter(); await page.click("#show"); await page.click("#approve"); await page.answered("#approved");
  await until("prompt", () => wrong.err.includes("from the browser: ")); wrong.stdin.end();
  await until("refused", () => wrong.code !== null); assert.equal(wrong.code, 6, "--yes does not skip the identity check");
  const who = cli(["whoami"]); assert.equal(who.code, 0, who.err);
  assert.ok(!who.err.includes("X25519 envelope"), "a new device has an X-Wing envelope: " + who.err);
  console.log("device login ok");

  const made = cli(["project", "create", "shop", "--env", "production"]); assert.equal(made.code, 0, made.err);
  const [project, env] = made.out.trim().split("\t");
  assert.equal(cli(["init", "-p", "shop", "-e", "production"]).code, 0);
  assert.equal(cli(["set", "API_KEY"], "s3cret").code, 0);
  assert.equal(cli(["get", "API_KEY"]).out, "s3cret");

  const enroll = cliLive(["machine", "create", "server", "-e", "shop/production", "--access", "read", "--out", "machine.key"]);
  const code2 = (await until("enroll code", () => enroll.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code2}`); await page.enter(); await page.click("#show");
  assert.equal(await page.text("#device-scope"), "project shop: production (read)");
  await page.click("#approve"); await page.answered("#approved");
  await until("enrolled", () => enroll.code !== null); assert.equal(enroll.code, 0, enroll.err);
  assert.equal(statSync(join(dir, "machine.key")).mode & 0o777, 0o600);
  const machine = (args, input) => spawnSync(bin("secrets-chad"), args, { input: input ?? "", encoding: "utf8", cwd: dir, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "m"), SECRETS_DEVICE: readFileSync(join(dir, "machine.key"), "utf8") } });
  assert.equal(machine(["get", "API_KEY"]).stdout, "s3cret"); assert.equal(machine(["set", "API_KEY"], "x").status, 4);
  assert.ok(enroll.err.includes("It can use: shop/production (read)"), enroll.err);
  console.log("machine device ok");

  const bare = mkdtempSync(join(temp, "bare-"));
  const ghDir = mkdtempSync(join(temp, "gh-")), ghEnv = { PATH: `${ghDir}:${process.env.PATH}` };
  writeFileSync(join(ghDir, "gh"), `#!/bin/sh\necho "$*" >> ${ghDir}/log\n[ "$1" = repo ] && echo jane/shop\n[ "$1 $2" = "secret set" ] && cat > ${ghDir}/key\nexit 0\n`, { mode: 0o755 });
  const ci = cliLive(["--yes", "machine", "create", "github-deploy", "-e", "shop/production", "--github", "--github-env", "prod"], dir, ghEnv);
  const code6 = (await until("ci code", () => ci.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code6}`); await page.enter(); await page.click("#show"); await page.click("#approve"); await page.answered("#approved");
  await until("stored", () => ci.code !== null); assert.equal(ci.code, 0, ci.err);
  const ghKey = readFileSync(join(ghDir, "key"), "utf8"), ghLog = readFileSync(join(ghDir, "log"), "utf8");
  assert.ok(ghKey.startsWith("sdc1_") && !(ci.out + ci.err + ghLog).includes(ghKey.slice(5, 40)), "the key goes to gh only");
  assert.ok(ghLog.includes("secret set SECRETS_DEVICE --repo jane/shop --env prod"), ghLog);
  assert.ok(ci.out.includes("secrets-chad -e shop/production run -- ") && ci.out.includes("environment: prod"), ci.out);
  const runner = (args) => spawnSync(bin("secrets-chad"), args, { encoding: "utf8", cwd: ghDir, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(ghDir, "c"), SECRETS_DEVICE: ghKey } });
  assert.equal(runner(["-e", "shop/production", "run", "--", "sh", "-c", "printf %s \"$API_KEY\""]).stdout, "s3cret");
  const listed = cli(["machine", "ls"]); assert.ok(listed.out.includes("github-deploy\tproduction (read)\tdev_"), listed.out);
  const ended = cli(["--yes", "machine", "revoke", "github-deploy"]); assert.equal(ended.code, 0, ended.err); assert.notEqual(runner(["-e", "shop/production", "get", "API_KEY"]).status, 0);
  assert.ok(!cli(["machine", "ls"]).out.includes("github-deploy")); rmSync(ghDir, { recursive: true });
  console.log("machine for github ok");

  const open = cliLive(["machine", "create", "anywhere", "--out", "open.key"], bare);
  const code5 = (await until("open code", () => open.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code5}`); await page.enter(); await page.click("#show");
  assert.equal(await page.text("#device-scope"), "environments that you choose");
  await page.click("#approve"); await until("a choice is needed", async () => (await page.text("#message")).includes("Choose a project"));
  assert.equal(open.code, null, "nothing was approved");
  await page.js(`{const e=document.querySelector("#device-project"); e.value=[...e.options].find((o) => o.textContent === "shop").value; e.dispatchEvent(new Event("change",{bubbles:true}))}`);
  await page.click("#device-envs li input"); await page.js(`{const e=document.querySelector("#device-access"); e.value="read-write"; e.dispatchEvent(new Event("change",{bubbles:true}))}`);
  await page.click("#approve"); await page.answered("#approved");
  await until("enrolled", () => open.code !== null); assert.equal(open.code, 0, open.err);
  assert.ok(open.err.includes("It can use: shop/production (read and write)"), open.err);
  const anywhere = (args, input) => spawnSync(bin("secrets-chad"), args, { input: input ?? "", encoding: "utf8", cwd: bare, env: { PATH: process.env.PATH, XDG_CONFIG_HOME: join(dir, "n"), SECRETS_DEVICE: readFileSync(join(bare, "open.key"), "utf8") } });
  assert.equal(anywhere(["get", "API_KEY", "-e", "shop/production"]).stdout, "s3cret");
  assert.equal(anywhere(["set", "FROM_MACHINE", "-e", "shop/production"], "x").status, 0);
  assert.equal(anywhere(["rm", "FROM_MACHINE", "-e", "shop/production"]).status, 0);
  rmSync(bare, { recursive: true });
  console.log("machine without a project ok");

  const denied = cliLive(["login", "--name", "thief"]);
  const code9 = (await until("user code", () => denied.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code9}`); await page.enter(); await page.click("#show"); await page.click("#deny"); await page.answered("#denied");
  await until("denied", () => denied.code !== null); assert.notEqual(denied.code, 0);

  await screens(page, admin);

  await page.go(WEB + "/#/account"); await page.enter();
  await until("device list", async () => (await page.js("document.querySelectorAll('#devices li').length")) === 2);
  await page.click(await page.mark("#devices", "laptop") + ".rename"); await page.type("#devices .rename-field", "kept name"); await page.click("#devices .cancel-name");
  assert.ok(!(await page.js(`!!document.querySelector("#devices .rename-field")`)), "Cancel closes the field");
  await page.click(await page.mark("#devices", "laptop") + ".rename"); assert.equal(await page.js(`document.querySelector("#devices .rename-field").value`), "laptop", "the field starts with the name");
  await page.type("#devices .rename-field", "   "); assert.ok(await page.js(`document.querySelector("#devices .save-name").disabled`), "a blank name cannot be saved");
  await page.type("#devices .rename-field", "work laptop"); await page.click("#devices .save-name"); await page.idle();
  await until("renamed", () => page.js(`!document.querySelector("#devices .rename-field") && [...document.querySelectorAll("#devices .device-name")].some((e) => e.textContent === "work laptop")`));
  assert.ok(!(await page.js(`[...document.querySelectorAll("#devices .device-name")].some((e) => e.textContent === "laptop")`)), "the old name is gone");
  const mine = cli(["device", "ls"]); assert.equal(mine.code, 0, mine.err); assert.ok(mine.out.includes("\twork laptop\t"), mine.out);
  console.log("device rename ok");
  await page.confirm(await page.mark("#devices", "work laptop") + ".revoke"); await page.has(".revoked");
  const theme = () => page.js("document.documentElement.getAttribute('data-theme')");
  await page.click("#theme"); const first = await theme(); await page.click("#theme"); assert.notEqual(await theme(), first); assert.ok(["light", "dark"].includes(await theme()));
  await page.send("Emulation.setDeviceMetricsOverride", { width: 375, height: 800, deviceScaleFactor: 1, mobile: true });
  const shown = () => page.js(`getComputedStyle(document.querySelector("#links")).display !== "none"`);
  await until("narrow layout", async () => !(await shown()));
  assert.ok(await page.js(`document.querySelector(".brand").getBoundingClientRect().right <= document.querySelector("#menu").getBoundingClientRect().left`), "the brand and the menu do not overlap");
  await page.click("#menu"); assert.ok(await shown(), "the menu opens"); assert.equal(await page.js(`document.querySelector("#menu").ariaExpanded`), "true");
  await page.click("#account"); assert.ok(!(await shown()), "a link closes the menu");
  await page.send("Emulation.clearDeviceMetricsOverride"); await until("wide layout", shown);
  assert.equal(await page.js("document.fonts.ready.then(() => [...document.fonts].filter((f) => f.status === 'loaded').length)"), 2, "both fonts load under the CSP");
  assert.equal(cli(["get", "API_KEY"]).code, 3, "a revoked device loses access");
  assert.equal(machine(["get", "API_KEY"]).stdout, "s3cret", "machine devices keep working");
  console.log("revocation ok");

  await page.click("#activity"); await page.has("#events .row");
  const activity = (await page.js("[...document.querySelectorAll('#events .row')].map((e) => [e.querySelector('span').textContent, e.querySelector('.soft').textContent.replace(/^\\S* /, '')])")).reverse();
  const out = "Log out", login2 = "Login with a passkey", pair = ["Device approved", "Device logged in"];
  const happened = ["You created the account", out, login2, out, login2, "Recovery key given post-quantum protection", ...pair, ...pair, ...pair, ...pair, ...pair, "Device denied", "Invite created", "Invite created", "Invite cancelled", ...pair, "New recovery key", "Passkey added", "Passkey removed", "Project deleted", "Device renamed", "Device revoked"];
  const bySecond = (events) => activity.map(([, at], i) => [at, events[i]]).sort((a, b) => activity.findIndex(([, t]) => t === a[0]) - activity.findIndex(([, t]) => t === b[0]) || (a[1] < b[1] ? -1 : 1));
  assert.equal(activity.length, happened.length); assert.deepEqual(bySecond(activity.map(([text]) => text)), bySecond(happened), "the order is free only in one second");
  console.log("activity ok");

  const before = machine(["get", "API_KEY"]).stdout;
  await page.identity(); await page.click("#rekey");
  const key2 = ((await page.has("#recovery"), await page.js(`document.querySelector("#recovery").dataset.key`)));
  assert.notEqual(key2, key, "a new recovery key");
  await page.type("#confirm-key", key2); await page.click("#saved"); await page.click("#tap"); await page.has("#replaced"); await page.idle();
  const fingerprint2 = await until("new fingerprint", async () => { const f = await page.text("#fingerprint"); return f !== fingerprint && f; });
  await page.go(WEB + "/"); assert.equal(await page.identity(), fingerprint2, "a reload keeps the new key");
  assert.equal(cli(["get", "API_KEY"]).code, 3, "the key replacement logs out every device");
  assert.equal(machine(["get", "API_KEY"]).stdout, before, "machine devices keep working");
  await page.click("#logout"); await page.has("#login"); await page.enter(); assert.equal(await page.identity(), fingerprint2, "the passkey opens the new key");
  const third = cliLive(["login", "--name", "laptop3"]);
  const code4 = (await until("user code", () => third.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code4}`); await page.enter(); await page.click("#show"); await page.click("#approve"); await page.answered("#approved");
  await until("prompt", () => third.err.includes("from the browser: ")); third.stdin.write(fingerprint2 + "\n"); await until("login", () => third.code !== null);
  assert.equal(third.code, 0, third.err);
  assert.equal(cli(["get", "API_KEY"]).out, before, "the secrets stay"); assert.equal(cli(["set", "API_KEY"], "newer").code, 0);
  assert.equal(machine(["get", "API_KEY"]).stdout, "newer");
  recoveryKey = key2; fingerprint = fingerprint2;
  console.log("identity replacement ok");

  await page.identity(); await page.click("#logout"); await page.has("#login");
  await page.send("WebAuthn.clearCredentials", { authenticatorId: auth });
  await page.go(WEB + "/recover/"); await page.type("#recover-email", "JANE@example.com");
  await page.type("#recover-key", recoveryKey.replace(/.$/, (c) => (c === "0" ? "1" : "0"))); await page.click("#recover");
  await until("bad key", async () => (await page.text("#message")).includes("recovery key"));
  await page.type("#recover-key", recoveryKey); await page.click("#recover"); await page.has("#account");
  assert.equal(await page.identity(), fingerprint, "recovery gives the same identity");
  await page.click("#logout"); await page.has("#login"); await page.enter(); assert.equal(await page.identity(), fingerprint, "the new passkey works");
  await page.has("#recovery-hold"); assert.ok((await page.js("[...document.querySelectorAll('.notice')].map((e) => e.textContent).join()")).includes("was recovered"), "the hold is shown");

  const again = cliLive(["login", "--name", "laptop2"]);
  const code3 = (await until("user code", () => again.err.match(/code ([A-Z]{4}-[A-Z]{4})/)))[1];
  await page.go(`${WEB}/device?user_code=${code3}`); await page.enter(); await page.click("#show"); await page.click("#approve"); await page.answered("#approved");
  await until("prompt", () => again.err.includes("from the browser: ")); again.stdin.write(fingerprint + "\n"); await until("login", () => again.code !== null);
  assert.equal(again.code, 0, again.err);
  assert.equal(cli(["set", "API_KEY"], "new").code, 0); assert.equal(machine(["get", "API_KEY"]).stdout, "new");
  console.log("recovery ok");

  await page.identity(); await page.click("#rekey");
  const held = ((await page.has("#recovery"), await page.js(`document.querySelector("#recovery").dataset.key`)));
  await page.type("#confirm-key", held); await page.click("#saved");
  await until("hold", async () => (await page.js("document.body.innerText")).includes("72 hours"));
  console.log("no identity replacement during the hold ok");


  const db = ["s.db", "s.db-wal"].map((f) => join(dir, f)).filter(existsSync).map((f) => readFileSync(f, "latin1")).join("");
  assert.ok(!db.includes("s3cret") && !db.includes("API_KEY"), "the database holds no name or value");
  const unexpected = page.problems.filter((p) => !/status of (404|401)|missing at least one of the default algorithm/.test(p));
  assert.equal(unexpected.filter((p) => /status of 403/.test(p)).length, 1, "one 403: the key replacement during the hold");
  assert.deepEqual(unexpected.filter((p) => !/status of 403/.test(p)), [], "no CSP violation or exception");
  console.log("all ok");
} catch (e) {
  if (globalThis.page) console.error("page:", await page.js("document.querySelector('main')?.innerText").catch(() => ""), page.problems, await page.js("window.__last").catch(() => ""));
  throw e;
} finally {
  for (const c of children) { c.kill(); if (still.has(c)) c.kill("SIGCONT"); }
  web.close(); await sleep(300); rmSync(temp, { recursive: true, force: true, maxRetries: 5 });
}
