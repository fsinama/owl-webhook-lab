/** The inspection page. Served from the lab itself: no file comes from anywhere else. */
export const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>owl-webhook-lab</title>
<link rel="stylesheet" href="/_lab/app.css">
</head>
<body>
<header>
  <h1>owl-webhook-lab</h1>
  <p id="status" role="status">Waiting for the first webhook.</p>
  <button id="clear" type="button">Clear all</button>
</header>
<main>
  <section aria-labelledby="events-title">
    <h2 id="events-title">Captured requests</h2>
    <table>
      <thead><tr><th scope="col">Received</th><th scope="col">Request</th><th scope="col">Size</th><th scope="col">Signature</th><th scope="col">Forward</th></tr></thead>
      <tbody id="events"></tbody>
    </table>
  </section>
  <section aria-labelledby="detail-title" id="detail" hidden>
    <h2 id="detail-title">Request</h2>
    <form id="replay">
      <label for="target">Replay to</label>
      <input id="target" name="target" type="url" required placeholder="http://localhost:3000/webhooks">
      <label id="sign-label" hidden><input id="sign" type="checkbox" checked> Sign again</label>
      <button type="submit">Replay</button>
      <output id="result"></output>
    </form>
    <h3>Headers</h3>
    <dl id="headers"></dl>
    <h3>Body</h3>
    <pre id="body"></pre>
  </section>
</main>
<script src="/_lab/app.js"></script>
</body>
</html>
`;

export const STYLE = `:root { --bg: #fbfbfa; --ink: #1c1c1c; --soft: #5c5c5c; --line: #d6d6d2; --panel: #ffffff; --bad: #a01212; --good: #17612b; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.5 system-ui, sans-serif; }
header { display: flex; flex-wrap: wrap; gap: 1rem; align-items: baseline; padding: 1rem 1.5rem; border-bottom: 1px solid var(--line); }
header p { flex: 1; margin: 0; color: var(--soft); }
h1 { margin: 0; font-size: 1.1rem; }
h2 { font-size: 1rem; margin: 0 0 .75rem; }
h3 { font-size: .9rem; margin: 1.25rem 0 .5rem; }
main { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1fr); gap: 1.5rem; padding: 1.5rem; }
@media (max-width: 900px) { main { grid-template-columns: minmax(0, 1fr); } }
section { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 1rem; min-width: 0; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: .4rem .5rem; border-bottom: 1px solid var(--line); vertical-align: top; }
th { font-weight: 600; color: var(--soft); font-size: .85rem; }
td button { all: unset; cursor: pointer; text-decoration: underline; overflow-wrap: anywhere; }
button:focus-visible, input:focus-visible { outline: 2px solid var(--ink); outline-offset: 2px; }
tr[aria-current="true"] { background: #f0f0ec; }
.bad { color: var(--bad); font-weight: 600; }
.good { color: var(--good); }
form { display: flex; flex-wrap: wrap; gap: .5rem; align-items: center; }
input[type="url"] { flex: 1; min-width: 12rem; padding: .4rem .5rem; border: 1px solid var(--soft); border-radius: 6px; font: inherit; }
form button, header button { padding: .4rem .8rem; border: 1px solid var(--ink); border-radius: 6px; background: var(--ink); color: var(--panel); font: inherit; cursor: pointer; }
header button { background: var(--panel); color: var(--ink); }
output { flex-basis: 100%; color: var(--soft); overflow-wrap: anywhere; }
dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: .15rem 1rem; margin: 0; font: 13px/1.5 ui-monospace, monospace; }
dt { color: var(--soft); }
dd { margin: 0; overflow-wrap: anywhere; }
pre { margin: 0; padding: .75rem; background: #f4f4f1; border-radius: 6px; overflow: auto; max-height: 60vh; font: 13px/1.5 ui-monospace, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
`;

// Captured payloads are untrusted: every value reaches the page through textContent.
export const SCRIPT = `"use strict";
const $ = (id) => document.getElementById(id);
let selected = null;
let config = {};

const api = async (path, options) => {
  const response = await fetch("/_lab" + path, options);
  if (!response.ok) throw new Error((await response.json()).error || response.statusText);
  return response.json();
};
const cell = (row, text, className) => {
  const td = row.insertCell();
  td.textContent = text;
  if (className) td.className = className;
  return td;
};
const size = (bytes) => (bytes < 1024 ? bytes + " B" : (bytes / 1024).toFixed(1) + " kB");

async function refresh() {
  const { events } = await api("/events?limit=200");
  $("status").textContent = events.length === 0
    ? "Waiting for the first webhook."
    : events.length + (events.length === 1 ? " request captured." : " requests captured.");
  const body = $("events");
  body.replaceChildren();
  for (const event of events) {
    const row = body.insertRow();
    if (event.id === selected) row.setAttribute("aria-current", "true");
    cell(row, new Date(event.receivedAt).toLocaleTimeString());
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = event.method + " " + event.path;
    button.addEventListener("click", () => show(event.id));
    row.insertCell().append(button);
    cell(row, size(event.size));
    const check = event.verification;
    cell(row, check ? (check.ok ? check.scheme + " valid" : check.scheme + " invalid") : "not checked", check ? (check.ok ? "good" : "bad") : "");
    const forward = event.forward;
    cell(row, forward ? String(forward.status ?? forward.error) : "", forward && !(forward.status < 400) ? "bad" : "");
  }
}

async function show(id) {
  selected = id;
  const event = await api("/events/" + id);
  $("detail").hidden = false;
  $("detail-title").textContent = event.method + " " + event.path + (event.query ? "?" + event.query : "");
  $("result").textContent = event.verification && !event.verification.ok ? "Signature refused: " + event.verification.reason : "";
  const list = $("headers");
  list.replaceChildren();
  for (const [name, value] of Object.entries(event.headers)) {
    const dt = document.createElement("dt");
    dt.textContent = name;
    const dd = document.createElement("dd");
    dd.textContent = value;
    list.append(dt, dd);
  }
  let text = event.bodyEncoding === "base64" ? "(binary, base64) " + event.body : event.body;
  try { text = JSON.stringify(JSON.parse(event.body), null, 2); } catch {}
  $("body").textContent = text || "(empty)";
  refresh();
}

$("replay").addEventListener("submit", async (submit) => {
  submit.preventDefault();
  if (!selected) return;
  $("result").textContent = "Sending.";
  try {
    const delivery = await api("/events/" + selected + "/replay", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ target: $("target").value, sign: config.scheme ? $("sign").checked : false }),
    });
    $("result").textContent = delivery.error
      ? "Failed: " + delivery.error
      : "Answered " + delivery.status + " in " + delivery.durationMs + " ms. " + (delivery.body || "");
  } catch (error) {
    $("result").textContent = "Failed: " + error.message;
  }
});

$("clear").addEventListener("click", async () => {
  await api("/events", { method: "DELETE" });
  selected = null;
  $("detail").hidden = true;
  refresh();
});

api("/config").then((value) => {
  config = value;
  if (config.forward) $("target").value = config.forward;
  if (config.scheme) {
    $("sign-label").hidden = false;
    $("sign-label").append(" (" + config.scheme + ")");
  }
});
refresh();
setInterval(() => refresh().catch(() => {}), 2000);
`;
