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
  await scenario("crash inside the file dialog", 9302, async () => { await open(); ps("act.ps1", "crash", waitDialog()); await sleep(3000); if (!exited) { await show("entry-error"); await page.click("#entry-qr"); dialog(qr); await sleep(1500); await show("entry-issuer"); await show("entry-error"); } });
  await scenario("tray toggle twice while the dialog is open", 9303, async () => { await open(); waitDialog(); ps("act.ps1", "toggle", "0"); await sleep(800); ps("act.ps1", "toggle", "0"); await sleep(800); dialog(qr); await sleep(1500); await show("entry-issuer"); });
  await scenario("second start while the dialog is open", 9304, async () => { await open(); waitDialog(); spawnSync(exe, [], { env: { ...process.env, E2E_PORT: "9399", OTP_VAULT_HOME: home, OTP_VAULT_SUPERVISED: "1" }, timeout: 8000 }); await sleep(800); dialog(qr); await sleep(1500); await show("entry-issuer"); });
  await scenario("minimise and restore while the dialog is open", 9305, async () => { await open(); waitDialog(); ps("act.ps1", "minimise", "0"); await sleep(800); dialog(qr); await sleep(1000); ps("act.ps1", "restore", "0"); await sleep(1000); await show("entry-issuer"); });
  await scenario("save dialog: write, crash, cancel; second click while open", 9306, async () => {
    await open(); waitDialog(); await page.click("#entry-qr"); await sleep(500); await show("entry-error"); dialog(qr); await sleep(1500); await page.click("#entry-save"); await sleep(800);
    const go = (name) => page.evaluate((n) => { window.res = "waiting"; window.go.main.App.Export({ kind: "csv", ids: [], password: "", title: "Save " + n, sheet: {} }).then((p) => (window.res = "saved " + p), (e) => (window.res = "error " + e)); }, name);
    const res = async () => { await sleep(1000); console.log("  export: " + await page.evaluate(() => window.res)); };
    await go("a"); dialog(path.join(home, "out")); await res(); console.log("  out.csv lines: " + fs.readFileSync(path.join(home, "out.csv"), "utf8").trim().split("\n").length);
    await go("b"); ps("act.ps1", "crash", waitDialog()); await res();
    await go("c"); dialog(""); await res();
  });
  await scenario("several files, icon, quit while a dialog is open", 9307, async () => {
    fs.writeFileSync(path.join(home, "a.txt"), "otpauth://totp/Eins:me?secret=JBSWY3DPEHPK3PXP\n"); fs.copyFileSync(qr, path.join(home, "b.png")); fs.copyFileSync(qr, path.join(home, "c c.png"));
    await page.click("#btn-import"); await page.click("#import-choose"); dialog(home); await sleep(700); dialog('"b.png" "c c.png"'); await sleep(1500);
    await show("import-found"); await page.click("#import-commit"); await sleep(1500); await show("count-label");
    const icon = () => page.evaluate(async () => (await window.go.main.App.List())[0].icon.slice(0, 30));
    await page.locator("button.icon-btn").last().click({ timeout: 3000 }).catch(() => console.log("  no menu button"));
    await page.evaluate(() => document.querySelector('#card-menu [data-act=iconFile]').click()); dialog(qr); await sleep(1500); console.log("  icon: " + await icon());
    await page.click("#btn-add"); await page.click("#entry-qr"); waitDialog(); await page.evaluate(() => { window.go.main.App.Quit(); }).catch(() => {}); await sleep(2000);
    console.log("  processes left: " + spawnSync("pwsh", ["-NoProfile", "-Command", "(Get-Process otp-vault -EA SilentlyContinue | Measure-Object).Count"], { encoding: "utf8" }).stdout.trim());
  });
  process.exit(0);
})();
