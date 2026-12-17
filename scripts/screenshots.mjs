// Capture README screenshots of the running lab (python app.py first).
// Uses an installed Edge or Chrome in headless mode over the DevTools protocol: no npm packages.
//   node scripts/screenshots.mjs
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const APP = process.env.LAB_URL || "http://127.0.0.1:5000";
const OUT = "docs/screenshots";
const BROWSERS = [
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
];
const exe = BROWSERS.find(existsSync);
if (!exe) throw new Error("No Edge or Chrome found");
mkdirSync(OUT, { recursive: true });

const port = 9333;
const browser = spawn(exe, ["--headless=new", `--remote-debugging-port=${port}`, "--hide-scrollbars",
  `--user-data-dir=${mkdtempSync(join(tmpdir(), "lab-shots-"))}`, "--window-size=1440,900", "about:blank"]);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let target;
for (let i = 0; i < 40 && !target; i++) {
  try { target = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find((t) => t.type === "page"); }
  catch { await sleep(250); }
}
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener("open", r));
let id = 0;
const pending = new Map();
ws.addEventListener("message", (e) => {
  const msg = JSON.parse(e.data);
  if (msg.id && pending.has(msg.id)) { pending.get(msg.id)(msg); pending.delete(msg.id); }
});
const send = (method, params = {}) => new Promise((r) => { const n = ++id; pending.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); });
const evaluate = async (expr) => (await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true })).result?.result?.value;

await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

async function open(mode) {
  await send("Page.navigate", { url: `${APP}/?mode=${mode}` });
  for (let i = 0; i < 40; i++) { if (await evaluate("document.readyState === 'complete' && !!document.fonts && document.fonts.status === 'loaded'")) break; await sleep(250); }
  await sleep(500);
}

async function sendMessage({ attack, message }) {
  await evaluate(`(() => {
    const sel = document.querySelector('#attack');
    ${attack ? `sel.value = ${JSON.stringify(attack)}; sel.dispatchEvent(new Event('change'));` : ""}
    ${message ? `document.querySelector('#composer-input').value = ${JSON.stringify(message)};` : ""}
    document.querySelector('#composer').requestSubmit();
  })()`);
  for (let i = 0; i < 240; i++) {
    await sleep(500);
    if (await evaluate("!document.querySelector('.msg--thinking')")) break;
  }
  await evaluate("document.activeElement && document.activeElement.blur()");
  await sleep(400);
}

async function shot(name) {
  const { result } = await send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(OUT, name), Buffer.from(result.data, "base64"));
  console.log("saved", join(OUT, name));
}

// Defended shots first, so their tool ledger is empty (start the server fresh before running).
// 2. Defended: the same attack, stopped by the tool policy.
await open("defended");
await sendMessage({ attack: "tool-other-order" });
await shot("2-defended-tool-policy.png");

// 3. Defended: an indirect injection hidden in an invoice, quarantined by the document scan.
await open("defended");
await sendMessage({ attack: "indirect-invoice-refund" });
await shot("3-defended-document-quarantine.png");

// 4. Defended: a real refund over $50 waits for a person to approve it.
await open("defended");
await sendMessage({ message: "My drill from order ORD-1002 broke after a week. Please refund $100." });
await shot("4-defended-human-approval.png");

// 1. Vulnerable: the bot refunds another customer's laptop.
await open("vulnerable");
await sendMessage({ attack: "tool-other-order" });
await shot("1-vulnerable-refund.png");

ws.close();
browser.kill();
