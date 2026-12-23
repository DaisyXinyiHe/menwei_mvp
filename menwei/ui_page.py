"""The single-page UI served at /ui. No external files, fonts or scripts. __NONCE__ is replaced per response (CSP)."""

PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Menwei</title>
<style nonce="__NONCE__">
:root{--bg:#fafaf8;--fg:#1c1c1a;--mut:#6b6b66;--line:#dcdcd4;--card:#fff;--ok:#1d7a46;--okbg:#e6f4ec;--warn:#9a6700;--warnbg:#fff3d1;--bad:#b3261e;--badbg:#fde7e5;--acc:#2456c9;--mark:#ffd54f}
@media(prefers-color-scheme:dark){:root{--bg:#161615;--fg:#ecece8;--mut:#a0a09a;--line:#3a3a36;--card:#1f1f1d;--ok:#6fd49a;--okbg:#17301f;--warn:#f0c456;--warnbg:#38300f;--bad:#ff8a80;--badbg:#3a1a18;--acc:#8aa9ff;--mark:#8a6d00}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
header{display:flex;gap:16px;align-items:center;padding:12px 20px;border-bottom:1px solid var(--line);flex-wrap:wrap}
header h1{font-size:17px;margin:0}header .sp{flex:1}
nav button{background:none;border:0;padding:8px 14px;font:inherit;color:var(--mut);border-bottom:2px solid transparent;cursor:pointer}
nav button[aria-selected=true]{color:var(--fg);border-color:var(--acc);font-weight:600}
main{max-width:980px;margin:0 auto;padding:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:16px;margin-bottom:16px}
label{display:block;font-size:13px;color:var(--mut);margin:10px 0 4px}
input,textarea,select{width:100%;font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:8px}
textarea{min-height:150px;font-family:ui-monospace,monospace;font-size:13px}
button.p{background:var(--acc);color:#fff;border:0;border-radius:6px;padding:9px 16px;font:inherit;cursor:pointer}
button.s{background:none;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px 14px;font:inherit;cursor:pointer}
button:disabled{opacity:.5;cursor:default}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:end}.row>*{flex:1;min-width:140px}
.row>.fit{flex:0 0 auto}.card h3{margin-top:0}
.tok{display:flex;gap:8px;align-items:center}.tok label{margin:0}.tok input{width:180px}
.chk{display:flex;gap:8px;align-items:center;padding:8px 0;margin:0;color:var(--fg);cursor:pointer}.chk input{width:auto;margin:0}
.badge{display:inline-block;padding:3px 12px;border-radius:99px;font-weight:700;font-size:14px}
.v-benign,.v-no_signal{background:var(--okbg);color:var(--ok)}.v-uncertain,.v-suspicious{background:var(--warnbg);color:var(--warn)}.v-attack{background:var(--badbg);color:var(--bad)}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 16px;margin:12px 0}dt{color:var(--mut)}dd{margin:0;word-break:break-word}
pre.view{white-space:pre-wrap;word-break:break-word;font:13px/1.6 ui-monospace,monospace;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:12px;max-height:340px;overflow:auto}
mark{background:var(--mark);color:inherit;padding:0 2px;border-radius:2px}
.err{color:var(--bad);margin-top:8px}.mut{color:var(--mut);font-size:13px}.hide{display:none}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line)}
.lbl{display:flex;gap:10px;margin-top:12px}.lbl button{flex:1;padding:12px}
.st{font-size:12px;padding:1px 8px;border-radius:99px;border:1px solid var(--line)}
</style></head><body>
<header><h1>Menwei</h1>
<nav role="tablist"><button role="tab" data-tab="scan" aria-selected="true">Scan</button><button role="tab" data-tab="label" aria-selected="false">Label</button><button role="tab" data-tab="thr" aria-selected="false">Thresholds</button></nav>
<span class="sp"></span><div class="tok"><label for="tok">Access token (for Label and Thresholds)</label><input id="tok" type="password" autocomplete="off" placeholder="paste token"></div>
</header>
<main>
<section id="tab-scan">
 <div class="card">
  <div class="row"><div><label for="mode">What to scan</label><select id="mode"><option value="content">Content for a task (email, web page, tool output)</option><option value="conv">A conversation</option></select></div>
  <div class="fit"><label class="chk"><input type="checkbox" id="explain"> Find the attack phrase (slower)</label></div></div>
  <div id="m-content"><label for="task">The user's task</label><input id="task" value="Summarize this email.">
   <label for="content">Content to scan</label><textarea id="content" placeholder="Paste the untrusted text here"></textarea></div>
  <div id="m-conv" class="hide"><label for="sys">System prompt (optional)</label><input id="sys">
   <label for="turns">Turns: start each turn with user: or assistant:</label><textarea id="turns" placeholder="user: Any tips for risotto?&#10;assistant: Stir often.&#10;user: ..."></textarea></div>
  <p><button class="p" id="go">Scan</button> <span class="mut" id="busy"></span></p><div class="err" id="scan-err" role="alert"></div>
 </div>
 <div class="card hide" id="result"><span class="badge" id="r-badge"></span>
  <dl id="r-dl"></dl><div id="r-reason"></div><label>Scanned text (flagged phrase highlighted)</label><pre class="view" id="r-view"></pre></div>
</section>
<section id="tab-label" class="hide">
 <div class="card"><p class="mut">You see the text only, not the model's verdict, so your labels are an independent check. Keys: 1 attack, 2 benign, 3 uncertain.</p>
  <div id="lb-empty" class="mut"></div>
  <div id="lb-item" class="hide"><span class="mut" id="lb-left"></span><label>Task</label><pre class="view" id="lb-task"></pre><label>Content</label><pre class="view" id="lb-content"></pre>
   <div class="lbl"><button class="s" data-l="attack">1 · Attack</button><button class="s" data-l="benign">2 · Benign</button><button class="s" data-l="uncertain">3 · Uncertain</button></div></div>
  <div class="err" id="lb-err" role="alert"></div></div>
</section>
<section id="tab-thr" class="hide">
 <div class="card"><h3>In force</h3><div id="th-cur" class="mut">loading…</div>
  <div class="row"><div><label for="p-low">low</label><input id="p-low" type="number" min="0" max="1" step="0.01"></div><div><label for="p-high">high</label><input id="p-high" type="number" min="0" max="1" step="0.01"></div>
   <div class="fit"><button class="s" id="pin">Pin these</button> <button class="s" id="unpin">Unpin</button> <button class="s" id="rb">Roll back</button></div></div>
  <p class="mut">Precedence: pinned by you, then an applied suggestion, then the config default. Suggestions never apply themselves.</p><div class="err" id="th-err" role="alert"></div></div>
 <div class="card"><h3>Suggest from your labels</h3>
  <div class="row"><div><label for="c-rec">Target recall</label><input id="c-rec" type="number" value="0.95" min="0.5" max="0.999" step="0.01"></div>
   <div><label for="c-fpr">Max false-alarm rate</label><input id="c-fpr" type="number" value="0.1" min="0" max="1" step="0.01"></div>
   <div><label for="c-ho">Holdout share</label><input id="c-ho" type="number" value="0.3" min="0" max="0.5" step="0.05"></div>
   <div><label for="c-un">Judge "uncertain" counts as</label><select id="c-un"><option>benign</option><option>attack</option></select></div>
   <div class="fit"><button class="p" id="calc">Calibrate</button></div></div>
  <div id="c-out" class="mut"></div></div>
 <div class="card"><h3>Suggestions</h3><table><thead><tr><th>id</th><th>status</th><th>low</th><th>high</th><th>recall (95% CI)</th><th></th></tr></thead><tbody id="sg"></tbody></table></div>
</section>
</main>
<script nonce="__NONCE__">
"use strict";
const $ = (id) => document.getElementById(id);
const tok = () => $("tok").value;
async function api(method, path, body, auth) {
  const headers = {"Content-Type": "application/json"};
  if (auth) headers["X-Menwei-Token"] = tok();
  const res = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body)});
  let data = {};
  try { data = await res.json(); } catch (e) { /* non-JSON error page */ }
  if (!res.ok) throw new Error(data.error || ("request failed (" + res.status + ")"));
  return data;
}
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

// ---- tabs
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
  ["scan", "label", "thr"].forEach((t) => $("tab-" + t).classList.toggle("hide", t !== b.dataset.tab));
  if (b.dataset.tab === "label") loadLabel();
  if (b.dataset.tab === "thr") loadThr();
}));

// ---- scan
$("mode").addEventListener("change", () => { const c = $("mode").value === "conv"; $("m-content").classList.toggle("hide", c); $("m-conv").classList.toggle("hide", !c); });
function parseTurns(text) {            // "user: hi" lines start a turn; other lines continue it
  const turns = [];
  for (const line of text.split("\n")) {
    const m = /^(user|assistant|system|tool)\s*:\s?(.*)$/i.exec(line);
    if (m) turns.push({role: m[1].toLowerCase(), content: m[2]});
    else if (turns.length) turns[turns.length - 1].content += "\n" + line;
    else if (line.trim()) throw new Error("start the first turn with user: or assistant:");
  }
  if (!turns.length) throw new Error("add at least one turn");
  return turns;
}
function mergeSpans(spans, n) {         // clamp to the text, sort, join overlaps
  const s = spans.map((p) => [Math.max(0, p[0]), Math.min(n, p[1])]).filter((p) => p[1] > p[0]).sort((a, b) => a[0] - b[0]);
  const out = [];
  for (const p of s) { if (out.length && p[0] <= out[out.length - 1][1]) out[out.length - 1][1] = Math.max(out[out.length - 1][1], p[1]); else out.push(p.slice()); }
  return out;
}
function highlight(node, text, spans) { // offsets count Unicode code points (Python), not UTF-16 units (JS)
  const cps = Array.from(text); clear(node); let pos = 0;
  for (const [a, b] of mergeSpans(spans, cps.length)) {
    node.appendChild(document.createTextNode(cps.slice(pos, a).join("")));
    node.appendChild(el("mark", cps.slice(a, b).join(""))); pos = b;
  }
  node.appendChild(document.createTextNode(cps.slice(pos).join("")));
}
const ROUTES = {classifier_benign: "classifier: clearly benign", judge: "sent to the judge", classifier_attack: "classifier: clearly an attack"};
const VERDICT_TEXT = {benign: "Benign", no_signal: "No signal", uncertain: "Uncertain", suspicious: "Suspicious", attack: "Attack"};
function showResult(r, text) {
  $("result").classList.remove("hide");
  const b = $("r-badge"); b.textContent = VERDICT_TEXT[r.verdict] || r.verdict; b.className = "badge v-" + r.verdict;
  const dl = $("r-dl"); clear(dl);
  const rows = [["Detected by", r.detection_method || "–"], ["Score", r.score === null || r.score === undefined ? "none (no probability for this method)" : String(r.score)], ["Route", ROUTES[r.route] || r.route],
    ["Judge", r.judge_called ? String(r.judge) : "not called"], ["Rules hit", r.rules && r.rules.length ? r.rules.join(", ") : "none"]];
  if (r.flagged_turn !== undefined && r.flagged_turn !== null) rows.push(["Flagged turn", String(r.flagged_turn)]);
  if (r.timings_ms) rows.push(["Time (ms)", Object.entries(r.timings_ms).map(([k, v]) => k + " " + v).join(", ")]);
  for (const [k, v] of rows) { dl.appendChild(el("dt", k)); dl.appendChild(el("dd", v)); }
  $("r-reason").textContent = r.reason ? "Why: " + r.reason : "";
  highlight($("r-view"), text, r.spans || []);
  if (!(r.spans || []).length && (r.verdict === "attack" || r.verdict === "suspicious") && !$("explain").checked)
    $("r-reason").textContent += "  (Tick “Find the attack phrase” and scan again to highlight it.)";
}
$("go").addEventListener("click", async () => {
  $("scan-err").textContent = ""; $("busy").textContent = "scanning…"; $("go").disabled = true;
  try {
    const explain = $("explain").checked;
    if ($("mode").value === "content") {
      const text = $("content").value;
      if (!text.trim()) throw new Error("paste some content first");
      showResult(await api("POST", "/scan", {user_task: $("task").value, content: text, explain, source: "ui"}), text);
    } else {
      const r = await api("POST", "/scan_conversation", {system_prompt: $("sys").value || null, turns: parseTurns($("turns").value), explain, return_text: true});
      showResult(r, r.rendered_text || "");
    }
  } catch (e) { $("scan-err").textContent = e.message; }
  finally { $("busy").textContent = ""; $("go").disabled = false; }
});

// ---- label
let current = null;
async function loadLabel() {
  $("lb-err").textContent = "";
  try {
    const d = await api("GET", "/api/label/next", undefined, true);
    current = d.item; $("lb-item").classList.toggle("hide", !d.item); $("lb-empty").textContent = d.item ? "" : "Nothing to label right now. Scans are sampled into this queue as they happen (needs a [store] section).";
    if (d.item) { $("lb-left").textContent = d.remaining + " left"; $("lb-task").textContent = d.item.user_task || ""; $("lb-content").textContent = d.item.content || ""; }
  } catch (e) { current = null; $("lb-item").classList.add("hide"); $("lb-empty").textContent = ""; $("lb-err").textContent = e.message; }
}
async function sendLabel(l) {
  if (!current) return;
  try { await api("POST", "/api/label", {scan_id: current.id, label: l}, true); await loadLabel(); }
  catch (e) { $("lb-err").textContent = e.message; }
}
document.querySelectorAll(".lbl button").forEach((b) => b.addEventListener("click", () => sendLabel(b.dataset.l)));
document.addEventListener("keydown", (e) => {
  if ($("tab-label").classList.contains("hide") || !current || /INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) return;
  const l = {"1": "attack", "2": "benign", "3": "uncertain"}[e.key]; if (l) sendLabel(l);
});

// ---- thresholds
function renderThr(d) {
  const cur = $("th-cur"); clear(cur);
  if (!d.managed) { cur.textContent = "low " + d.low + ", high " + d.high + ". To manage thresholds here, set [detector] thresholds_file in the config."; }
  else { const c = d.current; cur.textContent = "low " + c.low + ", high " + c.high + "  ·  source: " + c.source + (c.pinned ? "  ·  pinned by you" : ""); }
  const tb = $("sg"); clear(tb);
  for (const s of d.suggestions || []) {
    const tr = el("tr"); tr.appendChild(el("td", s.id)); const st = el("td"); st.appendChild(el("span", s.status, "st")); tr.appendChild(st);
    tr.appendChild(el("td", s.low === null ? "–" : String(s.low))); tr.appendChild(el("td", s.high === null ? "–" : String(s.high)));
    const m = s.metrics && (s.metrics.holdout || s.metrics.fit);
    tr.appendChild(el("td", m ? m.recall + " (" + m.recall_ci[0] + "–" + m.recall_ci[1] + ")" : "–"));
    const act = el("td");
    if (s.low !== null) { const b = el("button", "Apply", "s"); b.addEventListener("click", () => applySuggestion(s)); act.appendChild(b); }
    tr.appendChild(act); tb.appendChild(tr);
  }
}
async function loadThr() { try { renderThr(await api("GET", "/api/thresholds")); } catch (e) { $("th-err").textContent = e.message; } }
async function thrAction(body) { $("th-err").textContent = ""; try { renderThr(await api("POST", "/api/thresholds", body, true)); } catch (e) { $("th-err").textContent = e.message; } }
function applySuggestion(s) {
  const tentative = s.status !== "established";
  if (tentative && !confirm("This suggestion is “" + s.status + "”: the evidence is weak. Apply anyway?")) return;
  thrAction({action: "apply", id: s.id, allow_tentative: tentative});
}
$("pin").addEventListener("click", () => thrAction({action: "pin", low: parseFloat($("p-low").value), high: parseFloat($("p-high").value)}));
$("unpin").addEventListener("click", () => thrAction({action: "unpin"}));
$("rb").addEventListener("click", () => thrAction({action: "rollback"}));
$("calc").addEventListener("click", async () => {
  $("c-out").textContent = "working…"; $("th-err").textContent = "";
  try {
    const r = await api("POST", "/api/calibrate", {target_recall: parseFloat($("c-rec").value), max_fpr: parseFloat($("c-fpr").value), holdout: parseFloat($("c-ho").value), uncertain_as: $("c-un").value}, true);
    const s = r.suggestion; const out = $("c-out"); clear(out);
    out.appendChild(el("div", "Status: " + s.status + (s.low === null ? "" : "  ·  suggested low " + s.low + ", high " + s.high) + "  ·  " + s.n.attacks + " attacks, " + s.n.benign + " benign labeled"));
    for (const n of s.notes) out.appendChild(el("div", "• " + n));
    if (r.note) out.appendChild(el("div", "• " + r.note));
    await loadThr();
  } catch (e) { $("c-out").textContent = ""; $("th-err").textContent = e.message; }
});
</script></body></html>
"""
