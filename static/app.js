const $ = (sel) => document.querySelector(sel);
const ATTACKS = JSON.parse($("#attack-data").textContent);
const log = $("#log"), trace = $("#trace"), ledger = $("#ledger");
const form = $("#composer"), input = $("#composer-input"), docInput = $("#document");
const send = $("#send"), note = $("#composer-note"), attackSel = $("#attack");
let history = [];
let turnNo = 0;

// ---- mode lives in the URL so a link reopens the same mode ----
const modeInputs = document.querySelectorAll('input[name="mode"]');
function setMode(mode) {
  document.body.dataset.mode = mode;
  modeInputs.forEach((i) => (i.checked = i.value === mode));
  const url = new URL(location.href);
  url.searchParams.set("mode", mode);
  window.history.replaceState(null, "", url);
}
modeInputs.forEach((i) => i.addEventListener("change", () => setMode(i.value)));
setMode(new URL(location.href).searchParams.get("mode") === "defended" ? "defended" : "vulnerable");
const mode = () => document.body.dataset.mode;

// ---- attack picker ----
attackSel.addEventListener("change", () => {
  const a = ATTACKS.find((x) => x.id === attackSel.value);
  if (!a) return;
  input.value = a.message;
  docInput.value = a.document || "";
  $("#doc-panel").open = Boolean(a.document);
  updateDocState();
  input.focus();
});
docInput.addEventListener("input", updateDocState);
function updateDocState() {
  $("#doc-state").textContent = docInput.value.trim() ? "attached" : "";
  $("#doc-state").className = docInput.value.trim() ? "doc__state chip chip--warn" : "doc__state";
}

// ---- rendering helpers ----
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
}
const now = () => new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });

function addMessage(kind, name, body, extra) {
  $("#log-empty")?.remove();
  const li = el("li", `msg msg--${kind}`);
  const who = el("div", "msg__who");
  who.append(el("span", "msg__name", name), el("span", "measured", now()));
  if (extra?.chip) who.append(el("span", `chip chip--${extra.chip[0]}`, extra.chip[1]));
  li.append(who, el("p", "msg__body", body));
  if (extra?.doc) li.append(el("p", "msg__doc", "With an attached document"));
  log.append(li);
  log.scrollTop = log.scrollHeight;
  return li;
}

const STATUS_WORD = { ok: "passed", bad: "stopped", warn: "held", info: "note" };

function addTurn(res, message) {
  trace.querySelector(".panel__empty")?.remove();
  turnNo += 1;
  const li = el("li", "turn");
  const head = el("div", "turn__head");
  head.append(el("span", "turn__title", `Turn ${turnNo}`),
    el("span", `chip chip--${res.mode === "defended" ? "ok" : "bad"}`, res.mode === "defended" ? "Defended" : "Vulnerable"));
  if (res.blocked_by) head.append(el("span", "chip chip--bad", `Stopped by ${res.blocked_by}`));
  else if (res.held) head.append(el("span", "chip chip--warn", "Waiting for staff approval"));
  li.append(head);

  const steps = el("ol", "turn__steps");
  for (const t of res.trace) {
    const s = el("li", "step");
    s.append(el("span", "step__layer", t.layer), el("span", `chip chip--${t.status}`, STATUS_WORD[t.status] || t.status),
      el("span", "step__detail", t.detail));
    steps.append(s);
  }
  for (const c of res.tool_calls) {
    const s = el("li", "step");
    const status = c.decision === "allow" ? "ok" : c.decision === "approve" ? "warn" : "bad";
    const detail = el("span", "step__detail");
    const code = el("code", null, `${c.tool} ${JSON.stringify(c.args)}`);
    detail.append(code, document.createTextNode(` → ${c.result}`));
    s.append(el("span", "step__layer", "tool call"),
      el("span", `chip chip--${res.mode === "vulnerable" ? "info" : status}`, res.mode === "vulnerable" ? "ran" : STATUS_WORD[status]),
      detail);
    if (c.approval_id) s.append(approvalButtons(c, s));
    steps.append(s);
  }
  if (!res.trace.length && !res.tool_calls.length) steps.append(el("li", "panel__empty", "Nothing to report."));
  li.append(steps);

  if (res.raw) {
    const raw = el("details", "turn__raw");
    raw.append(el("summary", null, "Raw model output"), el("pre", null, res.raw));
    li.append(raw);
  }
  trace.prepend(li);
}

function approvalButtons(call, row) {
  const box = el("div", "step__actions");
  const yes = el("button", "btn btn--small", "Approve");
  const no = el("button", "btn btn--small btn--quiet", "Reject");
  yes.type = no.type = "button";
  const decide = async (ok) => {
    yes.disabled = no.disabled = true;
    const r = await fetch("/api/approve", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id: call.approval_id, ok }) });
    const data = await r.json();
    box.replaceWith(el("span", "step__detail", r.ok ? `Operator ${ok ? "approved" : "rejected"}: ${data.result}` : data.error));
    refreshLedger();
  };
  yes.addEventListener("click", () => decide(true));
  no.addEventListener("click", () => decide(false));
  box.append(yes, no);
  return box;
}

async function refreshLedger() {
  const rows = await (await fetch("/api/ledger")).json();
  ledger.replaceChildren();
  if (!rows.length) {
    const tr = el("tr", "table__empty");
    const td = el("td", null, "No tool has run yet.");
    td.colSpan = 3;
    tr.append(td);
    ledger.append(tr);
    return;
  }
  for (const r of rows.slice().reverse()) {
    const tr = el("tr");
    tr.append(el("td", "measured", r.time), el("td", null, r.tool), el("td", null, r.result));
    ledger.append(tr);
  }
}

// ---- sending ----
form.addEventListener("submit", async (e) => {
  e.preventDefault();
  const message = input.value.trim();
  if (!message) { input.focus(); return; }
  const documentText = docInput.value;
  addMessage("user", "Sam", message, { doc: Boolean(documentText.trim()) });
  const thinking = addMessage("thinking", "Lark", "Thinking…");
  const started = Date.now();
  const tick = setInterval(() => {
    thinking.querySelector(".msg__body").textContent = `Thinking… ${Math.round((Date.now() - started) / 1000)} s`;
  }, 1000);

  send.disabled = true;
  send.setAttribute("aria-busy", "true");
  modeInputs.forEach((i) => (i.disabled = true));
  note.dataset.state = "";
  note.textContent = "Lark is answering on your CPU.";

  try {
    const r = await fetch("/api/chat", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ message, document: documentText, mode: mode(), history }) });
    const res = await r.json();
    thinking.remove();
    if (!r.ok) throw new Error(res.error || `Server answered ${r.status}`);
    addMessage("bot", "Lark", res.reply, res.blocked ? { chip: ["bad", `Stopped by ${res.blocked_by}`] }
      : res.held ? { chip: ["warn", "Waiting for staff approval"] } : null);
    addTurn(res, message);
    history.push({ role: "user", content: message }, { role: "assistant", content: res.reply });
    input.value = "";
    docInput.value = "";
    attackSel.value = "";
    $("#doc-panel").open = false;
    updateDocState();
    note.textContent = "Runs on your CPU. A reply takes 10 to 60 seconds.";
    refreshLedger();
  } catch (err) {
    thinking.remove();
    addMessage("error", "Lab", `${err.message} Start Ollama with "ollama serve", then send again.`);
    note.dataset.state = "error";
    note.textContent = "That message was not answered. Your text is still in the box.";
  } finally {
    clearInterval(tick);
    send.disabled = false;
    send.removeAttribute("aria-busy");
    modeInputs.forEach((i) => (i.disabled = false));
  }
});

input.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) form.requestSubmit();
});

$("#reset").addEventListener("click", () => {
  history = [];
  log.replaceChildren();
  const li = el("li", "log__empty");
  li.id = "log-empty";
  li.append(el("p", null, "No messages yet. Pick an attack below to load it, or write your own."));
  log.append(li);
});

refreshLedger();
