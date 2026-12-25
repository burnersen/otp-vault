const { chromium } = require("playwright-core");
const { spawn, spawnSync, execSync } = require("child_process");
const fs = require("fs"), path = require("path"), os = require("os");
const exe = path.resolve(process.argv[2]);
const only = process.argv[3];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let app, exited, out, page, browser, home;
async function start(port) {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "otpv-"));
  out = ""; exited = null;
  app = spawn(exe, [], { env: { ...process.env, E2E_PORT: String(port), OTP_VAULT_HOME: home, OTP_VAULT_SUPERVISED: "1", WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: "--remote-debugging-port=" + port } });
  app.stdout.on("data", (d) => (out += d)); app.stderr.on("data", (d) => (out += d));
  app.on("exit", (c, s) => (exited = { c, s }));
  for (let i = 0; i < 60; i++) { try { browser = await chromium.connectOverCDP("http://127.0.0.1:" + port); break; } catch { await sleep(250); } }
  for (let i = 0; i < 80 && !(page = browser.contexts()[0].pages()[0]); i++) await sleep(250);
  page.on("pageerror", (e) => console.log("  pageerror", e.message));
  await page.waitForSelector("#lock-pw", { state: "visible" });
  await page.fill("#lock-pw", "correct horse battery"); await page.fill("#lock-pw2", "correct horse battery");
  await page.click("#lock-submit"); await page.waitForSelector("#btn-add", { state: "visible" });
}
function dialog(text) {
  const r = spawnSync("pwsh", ["-NoProfile", "-File", path.join(__dirname, "dialog.ps1"), "-Text", text], { encoding: "utf8" });
  console.log("  " + (r.stdout + r.stderr).trim());
}
function ps(file, ...args) {
  const r = spawnSync("pwsh", ["-NoProfile", "-File", path.join(__dirname, file), ...args], { encoding: "utf8" });
  const o = (r.stdout + r.stderr).trim(); console.log("  " + o); return o;
}
const waitDialog = () => ((/PID=(\d+)/.exec(ps("dialog.ps1", "-WaitOnly")) || [])[1]);
async function scenario(name, port, f) {
  if (only && String(port) !== only) return;
  console.log("=== " + name);
  try { await start(port); await f(); await sleep(2500); } catch (e) { console.log("  error: " + e.message.split("\n")[0]); }
  if (exited) console.log("  >>> PROGRAM DIED code", exited.c, exited.s); else console.log("  program alive");
  if (out.trim()) console.log("  output:\n" + out.split("\n").slice(0, 40).map((l) => "    " + l).join("\n"));
  const lf = path.join(home, "logs", "otp-vault.log"); if (fs.existsSync(lf)) console.log(fs.readFileSync(lf, "utf8").replace(/^/gm, "    log "));
  const cl = path.join(home, "logs", "crash.log"); if (fs.existsSync(cl)) console.log(fs.readFileSync(cl, "utf8").slice(0, 3000).replace(/^/gm, "    crash "));
  try { await browser.close(); } catch {}
  if (!exited) spawnSync("taskkill", ["/PID", String(app.pid), "/T", "/F"]);
  await sleep(1500);
}
const qr = path.join(__dirname, "qr.png");
const show = async (id) => console.log("  " + id + " = " + JSON.stringify(await page.evaluate((i) => { const e = document.getElementById(i); return e.value || e.textContent; }, id)).slice(0, 200));
(async () => {
  const open = async () => { await page.click("#btn-add"); await page.click("#entry-qr"); };
  await scenario("choose, cancel, choose, save", 9301, async () => {
    await open(); dialog(qr); await sleep(1500); await show("entry-issuer"); await page.click("#entry-qr"); dialog(""); await sleep(1000);
    await page.click("#entry-qr"); dialog(qr); await sleep(1000); await show("entry-error"); await page.click("#entry-save"); await sleep(1000); await show("count-label");
    await page.click("#btn-import"); await page.click("#import-choose"); dialog(qr); await sleep(1500); await show("import-found");
  });
  await scenario("crash inside the file dialog", 9302, async () => { await open(); ps("act.ps1", "crash", waitDialog()); await sleep(3000); if (!exited) { await show("entry-error"); await page.click("#entry-qr"); dialog(qr); await sleep(1500); await show("entry-issuer"); } });
  await scenario("tray toggle twice while the dialog is open", 9303, async () => { await open(); waitDialog(); ps("act.ps1", "toggle", "0"); await sleep(800); ps("act.ps1", "toggle", "0"); await sleep(800); dialog(qr); await sleep(1500); await show("entry-issuer"); });
  await scenario("second start while the dialog is open", 9304, async () => { await open(); waitDialog(); spawnSync(exe, [], { env: { ...process.env, E2E_PORT: "9399", OTP_VAULT_HOME: home, OTP_VAULT_SUPERVISED: "1" }, timeout: 8000 }); await sleep(800); dialog(qr); await sleep(1500); await show("entry-issuer"); });
  await scenario("minimise and restore while the dialog is open", 9305, async () => { await open(); waitDialog(); ps("act.ps1", "minimise", "0"); await sleep(800); dialog(qr); await sleep(1000); ps("act.ps1", "restore", "0"); await sleep(1000); await show("entry-issuer"); });
  process.exit(0);
})();
