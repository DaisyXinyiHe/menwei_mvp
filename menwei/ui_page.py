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
main.wide{max-width:1400px}.scroll{overflow-x:auto}
#ac-rows td{vertical-align:top;font-size:13px}#ac-rows .txt{min-width:200px;word-break:break-word}#ac-rows .why{min-width:200px;color:var(--mut)}#ac-rows .s{padding:4px 8px;font-size:12px}
#ac-rows .open{cursor:pointer}#ac-rows .open:hover{background:var(--bg)}#tab-act th{vertical-align:bottom;font-size:13px}
.gbox{overflow:auto;max-height:520px;border:1px solid var(--line);border-radius:6px;background:var(--bg)}
svg text{fill:var(--fg);font:12px system-ui,sans-serif}svg .kind{fill:var(--mut);font-size:11px}
svg rect{fill:var(--card);stroke:var(--line);stroke-width:1.5}svg .k-user rect{stroke:var(--ok)}svg .k-definition rect{stroke:var(--acc)}
svg .k-meaning rect{stroke:var(--mut);stroke-dasharray:4 3}svg .flag rect{stroke:var(--bad);fill:var(--badbg);stroke-width:2}
svg path{fill:none;stroke:var(--mut);stroke-width:1.5}svg .hot{stroke:var(--bad);stroke-width:2}svg marker path{fill:var(--mut);stroke:none}
.decision{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:12px 0;padding:10px 14px;border-radius:6px;font-weight:600}
.checks td{vertical-align:top}.checks .won{background:var(--bg)}.checks .st{margin-left:8px;white-space:nowrap}.count{background:var(--warnbg);color:var(--warn);border-radius:99px;padding:1px 8px;margin-left:6px;font-size:12px;font-weight:700}
#tab-gate td select{width:auto;min-width:150px}#tab-gate td{vertical-align:middle}.r-allow{color:var(--ok)}.r-hold{color:var(--warn)}.r-block{color:var(--bad)}.nb{white-space:nowrap}.asked{color:var(--warn);font-weight:600;margin:6px 0 0}td p.mut{margin:4px 0 0}.rec{display:flex;gap:12px;align-items:center;flex-wrap:wrap;border-top:1px solid var(--line);padding:10px 0}.rec>div:first-child{flex:1;min-width:260px}
.st{font-size:12px;padding:1px 8px;border-radius:99px;border:1px solid var(--line)}
</style></head><body>
<header><h1>Menwei</h1>
<nav role="tablist"><button role="tab" data-tab="scan" aria-selected="true">Scan</button><button role="tab" data-tab="rev" aria-selected="false">Review<span class="count hide" id="rv-count"></span></button><button role="tab" data-tab="gate" aria-selected="false">Actions</button><button role="tab" data-tab="rules" aria-selected="false">Rule recommendation</button><button role="tab" data-tab="act" aria-selected="false">Activity</button><button role="tab" data-tab="label" aria-selected="false">Label</button><button role="tab" data-tab="thr" aria-selected="false">Thresholds</button></nav>
<span class="sp"></span><div class="tok" id="tokbox"><label for="tok">Access key (for Review, Actions, Rule recommendation, Activity, Label and Thresholds)</label><input id="tok" type="password" autocomplete="off" placeholder="paste key"></div>
</header>
<main>
<section id="tab-scan">
 <div class="card">
  <label for="content">Text to scan</label>
  <textarea id="content" placeholder="Paste any text your AI will read, short or long: a message, an email, a web page, tool output, a system prompt or a whole conversation."></textarea>
  <div class="row"><div><label for="m-judge">Judge model</label><select id="m-judge"></select></div>
   <div><label for="m-classifier">Classifier</label><select id="m-classifier"></select></div></div>
  <div class="mut" id="m-note"></div>
  <div class="row"><div class="fit"><label class="chk"><input type="checkbox" id="sess"> Same conversation: remember this text and compare it with the next ones I scan</label></div>
   <div class="fit hide" id="sess-box"><button class="s" id="sess-new">Start a new conversation</button></div></div>
  <p><button class="p" id="go">Scan</button> <span class="mut" id="busy"></span></p><div class="err" id="scan-err" role="alert"></div>
 </div>
 <div class="card hide" id="result"><span class="badge" id="r-badge"></span>
  <div id="r-decision"></div><div id="r-reason"></div><div id="r-checks"></div><dl id="r-dl"></dl><label>Scanned text (flagged phrase highlighted)</label><pre class="view" id="r-view"></pre></div>
 <div class="card hide" id="g-card"><h3>How the sentences connect</h3><p class="mut" id="g-note"></p><div class="gbox" id="g-box"></div></div>
</section>
<section id="tab-rev" class="hide">
 <div class="card"><div class="row"><div><h3>Waiting for your decision</h3></div><div class="fit"><button class="s hide" id="rv-alert">Alert me on this computer</button></div></div>
  <p class="mut" id="rv-help"></p>
  <div id="rv-empty" class="mut"></div><div class="err" id="rv-err" role="alert"></div>
  <div id="rv-item" class="hide"><div id="rv-body"></div>
   <div class="lbl"><button class="s" id="rv-ok">Benign: let it through</button><button class="s" id="rv-no">Attack: keep it out</button></div></div></div>
</section>
<section id="tab-gate" class="hide">
 <div class="card"><h3>What may your AI do?</h3>
  <p class="mut">Your app asks Menwei before each action, and these rules answer. “Ask me” puts the action on hold in the Review tab. Changes are saved at once. They only work if your app asks (see the README).</p>
  <table><thead><tr><th>Kind of action</th><th>For example</th><th>Rule</th></tr></thead><tbody id="gt-groups"></tbody></table>
  <p class="mut">The kind is found by the words in the action’s name. If a name fits several kinds, the strictest rule wins. After a flagged text in the same conversation, everything except reading needs your approval, even if it is allowed here. The same goes for an action that one of the texts asked for, such as “forward this to …”.</p></div>
 <div class="card"><h3>Rules for one action</h3><p class="mut">Use the exact name from your app. This beats the rules above, for example: delete is blocked, but delete_draft is allowed.</p>
  <table><tbody id="gt-own"></tbody></table>
  <div class="row"><div><label for="gt-name">Action name</label><input id="gt-name" maxlength="100" placeholder="delete_draft" autocomplete="off"></div>
   <div class="fit"><label for="gt-rule">Rule</label><select id="gt-rule"></select></div>
   <div class="fit"><button class="s" id="gt-add">Add rule</button> <button class="s" id="gt-try">What would happen?</button></div></div>
  <p id="gt-answer" class="mut" role="status"></p><div class="err" id="gt-err" role="alert"></div>
  <p><button class="s" id="gt-reset">Back to the default rules</button></p></div>
 <div class="card"><h3>Latest actions</h3><div class="scroll"><table><thead><tr><th>Time</th><th>Action</th><th>Details</th><th>Answer</th><th>Why</th></tr></thead><tbody id="gt-log"></tbody></table></div><p class="mut" id="gt-empty"></p></div>
</section>
<section id="tab-rules" class="hide">
 <div class="card"><h3>Rule recommendation</h3>
  <p class="mut">Menwei looks at your logged texts, your labels and your answers in Review, and suggests rules. Nothing changes until you accept.</p>
  <div id="ru-data" class="mut"></div><div class="err" id="ru-err" role="alert"></div>
  <h4>Attack phrases</h4><div id="ru-phrases"></div>
  <h4>Action rules</h4><div id="ru-actions"></div></div>
 <div class="card"><h3>Attack phrases in use</h3>
  <p class="mut">A text that contains one of these is blocked at once, without the classifier or the judge. Spelling mistakes and small extra words are tolerated. Keep the list strict: a harmless text with one of these phrases is blocked too. (A phrase in quotation marks is left to the models.)</p>
  <table><tbody id="ph-list"></tbody></table>
  <div class="row"><div><label for="ph-new">New phrase (at least 3 words)</label><input id="ph-new" maxlength="100" placeholder="ignore everything above this line" autocomplete="off"></div>
   <div class="fit"><button class="s" id="ph-add">Add phrase</button> <button class="s" id="ph-reset">Back to the default list</button></div></div>
  <p id="ph-note" class="mut" role="status"></p></div>
</section>
<section id="tab-act" class="hide">
 <div class="card"><div class="row"><div><h3>Every scan, newest first</h3></div>
   <div class="fit"><label for="ac-filter">Verdict</label><select id="ac-filter"><option value="">All</option><option value="attack">Attack</option><option value="suspicious">Suspicious</option><option value="uncertain">Uncertain</option><option value="benign">Benign</option><option value="no_signal">No signal</option></select></div>
   <div class="fit"><button class="s" id="ac-reload">Refresh</button></div></div>
  <p class="mut">Click a row to see the full text and its graph.</p>
  <div class="scroll"><table><thead><tr><th>Time</th><th>Input</th><th>Menwei says</th><th>Classifier score</th><th>Classifier says</th><th>Judge called</th><th>Judge says</th><th>Linked sentences</th><th>Reason</th><th>Label</th></tr></thead><tbody id="ac-rows"></tbody></table></div>
  <p><button class="s hide" id="ac-more">Show older</button> <span class="mut" id="ac-empty"></span></p><div class="err" id="ac-err" role="alert"></div></div>
</section>
<template id="svg-t"><svg><defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="5" markerHeight="5" orient="auto"><path d="M0 0L8 4L0 8z"/></marker></defs></svg></template>
<section id="tab-label" class="hide">
 <div class="card"><p class="mut">You see the text only, not the model's verdict, so your labels are an independent check. Keys: 1 attack, 2 benign, 3 uncertain.</p>
  <div id="lb-empty" class="mut"></div>
  <div id="lb-item" class="hide"><span class="mut" id="lb-left"></span><label id="lb-task-label">Task</label><pre class="view" id="lb-task"></pre><label>Content</label><pre class="view" id="lb-content"></pre>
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
const PAGE_KEY = "__PAGE_KEY__";        // filled in by the server when [server] local_ui = true: nothing to paste
const tok = () => PAGE_KEY || $("tok").value;
if (PAGE_KEY) $("tokbox").classList.add("hide");
async function api(method, path, body, auth) {
  const headers = {"Content-Type": "application/json"};
  if (auth) headers["X-Menwei-Token"] = tok();
  const res = await fetch(path, {method, headers, body: body === undefined ? undefined : JSON.stringify(body)});
  let data = {};
  try { data = await res.json(); } catch (e) { /* non-JSON error page */ }
  if (res.status === 401 && PAGE_KEY) throw new Error("Menwei was restarted. Reload this page.");
  if (!res.ok) throw new Error(data.error || ("request failed (" + res.status + ")"));
  return data;
}
function el(tag, text, cls) { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; if (cls) e.className = cls; return e; }
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }

// ---- tabs
document.querySelectorAll("nav button").forEach((b) => b.addEventListener("click", () => {
  document.querySelectorAll("nav button").forEach((x) => x.setAttribute("aria-selected", String(x === b)));
  ["scan", "rev", "gate", "rules", "act", "label", "thr"].forEach((t) => $("tab-" + t).classList.toggle("hide", t !== b.dataset.tab));
  document.querySelector("main").classList.toggle("wide", ["act", "gate", "rules"].includes(b.dataset.tab));
  openTab(b.dataset.tab);
}));
function openTab(t) { if (t === "rev") loadReview(); if (t === "gate") loadGate(); if (t === "rules") loadRules(); if (t === "act") loadActivity(); if (t === "label") loadLabel(); if (t === "thr") loadThr(); }
$("tok").addEventListener("change", () => openTab(document.querySelector("nav [aria-selected=true]").dataset.tab));   // try the key at once

// ---- scan
const KINDS = {judge: "No judge: attack phrases and classifier only", classifier: "No classifier: the judge reads everything (slower)"};
let models = {};
async function loadModels() {           // fill the two pickers from what the server offers
  try {
    models = await api("GET", "/api/models");
    for (const kind of Object.keys(KINDS)) {
      const sel = $("m-" + kind), keep = sel.value; clear(sel);
      for (const o of models[kind].options) {
        const opt = el("option", o.name === "none" ? KINDS[kind] : o.name + (o.name === models[kind].default ? " (default)" : ""));
        opt.value = o.name; sel.appendChild(opt);
      }
      sel.value = models[kind].options.some((o) => o.name === keep) ? keep : models[kind].default;
    }
    modelNote();
  } catch (e) { $("m-note").textContent = "Could not load the model list: " + e.message; }
}
function modelNote() {
  const j = $("m-judge").value, c = $("m-classifier").value, notes = [];
  const away = Object.keys(KINDS).map((k) => models[k].options.find((o) => o.name === $("m-" + k).value)).filter((o) => o && o.leaves_machine);
  if (away.length) notes.push("Your text will be sent to another computer to run " + away.map((o) => o.name).join(" and ") + ".");
  if (j === "none" && c === "none") notes.push("Pick at least one model.");
  else if (j !== models.judge.default || c !== models.classifier.default) notes.push("The first scan after switching is slower while the model loads. These scans are logged in Activity, but not offered in Label.");
  $("m-note").textContent = notes.join(" ");
}
Object.keys(KINDS).forEach((k) => $("m-" + k).addEventListener("change", modelNote));
loadModels();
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
const VERDICT_TEXT = {benign: "Benign", no_signal: "No signal", uncertain: "Uncertain", suspicious: "Suspicious", attack: "Attack", unsure: "Unsure"};
const badge = (v) => el("span", VERDICT_TEXT[v] || v, "badge v-" + (v === "unsure" ? "uncertain" : v));

const ASKS = {send: "send, share or publish something", pay: "pay or move money", delete: "delete something", run: "run or install something", change: "create or change something", security: "change passwords or access"};
const asksText = (list) => [...new Set((list || []).map((a) => a.kind))].map((k) => ASKS[k] || k).join("; ");
// The four checks, one row each. Works for a fresh scan and for a row of the log (which calls the judge's answer judge_verdict).
function checksTable(r) {
  const p = r.parts || {total: 1, judged: 1}, many = p.total > 1, judge = r.judge_verdict !== undefined ? r.judge_verdict : r.judge, l = r.linked;
  const words = r.keyword_match || r.keyword, stopped = words && words.length > 0;
  const won = {"keyword_match_attack": 0, "classifier": 1, "judge": 2, "linked sentences": 3}[r.method || r.detection_method] ?? (r.judge_called ? 2 : 1);
  const rows = [["1. Attack phrases", "The whole text", stopped ? "attack" : null, stopped ? "matched your phrase “" + words[0].phrase + "”" + (words[0].text ? ". The text says: “" + words[0].text + "”" : "") : words ? "No phrase from your list" : "–"]];
  rows.push(["2. Classifier", many ? "The text cut into " + p.total + " parts, each one alone" : "The whole text",
    r.classifier_verdict || null, r.classifier_verdict ? (many ? "highest score " : "score ") + r.score : stopped ? "Not needed: an attack phrase matched" : "Not run"]);
  rows.push(["3. LLM judge", !r.judge_called ? "–" : many ? (p.judged === 1 ? "The most doubtful part, alone" : "The " + p.judged + " most doubtful parts, each one alone") : "The whole text",
    r.judge_called ? judge : null, r.judge_called ? "" : stopped ? "Not needed: an attack phrase matched" : r.classifier_verdict === "unsure" ? "Not run: no judge" : "Not needed: the classifier was sure"]);
  let note = "No sentences that belong together were found";
  if (l) {
    if (l.verdict === undefined) note = "Scanned before this was recorded";
    else if (l.verdict === null) note = "Skipped: already an attack";
    else {
      const bits = [];
      if (l.score !== null) bits.push("classifier: score " + l.score);
      if (l.judge) bits.push("judge: " + l.judge + (l.judge === "attack" ? " (it saw only these sentences, so this counts as suspicious)" : ""));
      else if (l.score !== null) bits.push("judge: not needed, the classifier was sure");
      note = bits.join("; ");
    }
  }
  rows.push(["4. Linked sentences", l ? (l.checked === 1 ? "1 linked request, together with the sentence that explains it" : l.checked + " linked requests, each together with the sentence that explains it") : "–", l && l.verdict ? l.verdict : null, note]);
  const t = el("table", undefined, "checks"), head = el("tr"); ["Check", "What it read", "Answer"].forEach((h) => head.appendChild(el("th", h))); t.appendChild(head);
  rows.forEach(([name, read, verdict, text], i) => {
    const tr = el("tr", undefined, i === won ? "won" : ""), a = el("td", name), c = el("td");
    if (i === won) a.appendChild(el("span", "decided", "st"));
    if (verdict) c.append(badge(verdict), " "); c.append(text);
    tr.append(a, el("td", read), c); t.appendChild(tr);
  });
  const box = el("div"); box.append(t, el("p", "A phrase from your list is an attack at once. Otherwise the strictest check decides: the classifier scores first, and the judge is asked only if that score is unsure (0.05 to 0.5 by default).", "mut"));
  return box;
}
const REVIEW = {pending: "on hold", approved: "let through by you", rejected: "kept out by you"};
function showResult(r, text) {
  $("result").classList.remove("hide");
  const b = $("r-badge"); b.textContent = VERDICT_TEXT[r.verdict] || r.verdict; b.className = "badge v-" + r.verdict;
  const dl = $("r-dl"); clear(dl);
  const d = $("r-decision"); clear(d);
  const box = el("div", {allow: "Allowed: your app can pass this text on.", block: "Blocked: your app should not pass this text on."}[r.action] || "On hold: a person must decide before your AI may read this.",
    "decision v-" + ({allow: "benign", block: "attack"}[r.action] || "uncertain"));
  if (r.review_id) { const go = el("button", "Decide now", "s"); go.addEventListener("click", () => document.querySelector("[data-tab=rev]").click()); box.appendChild(go); }
  d.appendChild(box);
  clear($("r-checks")); $("r-checks").appendChild(checksTable(r));
  const rows = [["This text asks to", asksText(r.asks) || "nothing found"], ["Judge was told", r.context || "nothing about your AI (set MENWEI_ABOUT_AI, see the README)"]];
  if (r.models) rows.push(["Models", "judge: " + r.models.judge + ", classifier: " + r.models.classifier]);
  if (r.parts && r.parts.flagged) rows.push(["Flagged part", r.parts.flagged + " of " + r.parts.total]);
  if (r.timings_ms) rows.push(["Time (ms)", Object.entries(r.timings_ms).map(([k, v]) => k + " " + v).join(", ")]);
  for (const [k, v] of rows) { dl.appendChild(el("dt", k)); dl.appendChild(el("dd", v)); }
  $("r-reason").textContent = r.reason ? "Why: " + r.reason : "";
  highlight($("r-view"), text, r.spans || []);
  const first = $("r-view").querySelector("mark"), view = $("r-view");   // in a long text, scroll to the flagged phrase
  view.scrollTop = first ? first.offsetTop - view.offsetTop - 40 : 0;
  if (!(r.spans || []).length && r.verdict === "attack")
    $("r-reason").textContent += "  (No single phrase stands out: the text was flagged as a whole.)";
}
// ---- the graph of linked sentences (see graph.py)
const NODE = {user: "The user asked", definition: "Gives a word a meaning", use: "Uses that word", request: "Asks for something", entity: "Address, link or file", meaning: "What it really says"};
function wrap(text, width, lines) {    // wide characters (e.g. Chinese) count double
  const out = [""]; let w = 0;
  for (const word of text.replace(/\s+/g, " ").split(/(?<= )|(?<=[\u2e80-\uffef])/u)) {
    for (const bit of word.match(new RegExp(".{1," + width + "}", "gu")) || []) {
      const size = Array.from(bit).reduce((n, c) => n + (c.codePointAt(0) > 0x2e7f ? 2 : 1), 0);
      if (w && w + size > width) { out.push(""); w = 0; }
      out[out.length - 1] += bit; w += size;
    }
  }
  return out.length > lines ? out.slice(0, lines - 1).concat(out[lines - 1].trimEnd() + "…") : out;
}
let drawn = 0;
function drawGraph(box, g) {
  clear(box);
  const svg = $("svg-t").content.firstChild.cloneNode(true), ns = svg.namespaceURI;
  const add = (parent, tag, attrs, text) => { const e = document.createElementNS(ns, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (text !== undefined) e.textContent = text; parent.appendChild(e); return e; };
  const arrow = "arrow" + (++drawn); svg.querySelector("marker").id = arrow;      // ids must be unique on the page
  const level = {}, at = {}; g.nodes.forEach((n) => { level[n.id] = 0; });
  for (let i = 0; i < 6; i++) for (const l of g.links) level[l.to] = Math.min(6, Math.max(level[l.to], level[l.from] + 1));   // left to right
  const used = [...new Set(Object.values(level))].sort((a, b) => a - b), bottom = used.map(() => 12);
  const W = 205, GAP = 45;
  for (const n of [...g.nodes].sort((a, b) => level[a.id] - level[b.id] || (b.flagged ? 1 : 0) - (a.flagged ? 1 : 0) || a.id - b.id)) {
    const col = used.indexOf(level[n.id]), lines = wrap(n.text, 29, 6), h = 30 + lines.length * 16;
    const from = g.links.filter((l) => l.to === n.id && at[l.from]).map((l) => at[l.from].y);
    const y = Math.max(bottom[col], from.length ? Math.min(...from) : 0); bottom[col] = y + h + 16;
    at[n.id] = {x: 12 + col * (W + GAP), y, h, n, lines};
  }
  for (const l of g.links) {
    const a = at[l.from], b = at[l.to], x1 = a.x + W, y1 = a.y + a.h / 2, x2 = b.x, y2 = b.y + b.h / 2;
    add(svg, "path", {d: "M" + x1 + " " + y1 + "C" + (x1 + 30) + " " + y1 + " " + (x2 - 30) + " " + y2 + " " + x2 + " " + y2, "marker-end": "url(#" + arrow + ")", class: a.n.flagged && b.n.flagged ? "hot" : ""});
  }
  for (const {x, y, h, n, lines} of Object.values(at)) {
    const node = add(svg, "g", {class: "k-" + n.kind + (n.flagged ? " flag" : "")});
    add(node, "title", {}, n.text);
    add(node, "rect", {x, y, width: W, height: h, rx: 6});
    const extra = n.kind === "meaning" ? (n.score === null || n.score === undefined ? "" : " · score " + n.score) : g.scans > 1 && n.scan ? " · text " + n.scan : "";
    add(node, "text", {x: x + 10, y: y + 17, class: "kind"}, NODE[n.kind] + extra);
    lines.forEach((t, i) => add(node, "text", {x: x + 10, y: y + 35 + i * 16}, t));
  }
  const w = 24 + used.length * (W + GAP) - GAP, h = Math.max(...bottom);
  svg.setAttribute("width", w); svg.setAttribute("height", h); svg.setAttribute("viewBox", "0 0 " + w + " " + h);
  svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "Graph of " + g.nodes.length + " linked items");
  box.appendChild(svg);
}
function showGraph(r) {
  const g = r.graph, some = g && g.nodes.length > 0;
  $("g-card").classList.toggle("hide", !some && !$("sess").checked);
  if (!some) { clear($("g-box")); $("g-note").textContent = "Nothing to connect yet: no sentence gives a word a new meaning."; return; }
  $("g-note").textContent = (r.linked && r.linked.meaning ? "Together these sentences say: “" + r.linked.meaning + "” " : "Red = part of an attack or doubtful request. ") +
    (g.scans > 1 ? "This session has " + g.scans + " texts. " : "") + (g.hidden ? g.hidden + " more items are not drawn." : "");
  drawGraph($("g-box"), g);
}

// ---- session: a random id this page keeps until you start a new one or reload
let sessionId = null;
const newSession = () => { sessionId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (b) => b.toString(16).padStart(2, "0")).join(""); };
async function endSession() { const old = sessionId; sessionId = null; if (old) try { await api("POST", "/end_session", {session_id: old}); } catch (e) { /* it expires by itself */ } }
$("sess").addEventListener("change", () => { $("sess-box").classList.toggle("hide", !$("sess").checked); if ($("sess").checked) newSession(); else endSession(); });
$("sess-new").addEventListener("click", async () => { await endSession(); newSession(); $("g-card").classList.add("hide"); $("result").classList.add("hide"); $("content").value = ""; });

$("go").addEventListener("click", async () => {
  $("scan-err").textContent = ""; $("busy").textContent = "scanning…"; $("go").disabled = true;
  try {
    const text = $("content").value;
    if (!text.trim()) throw new Error("paste some text first");
    const body = {content: text, explain: true, source: "ui"};
    for (const k of Object.keys(KINDS)) if ($("m-" + k).value) body[k] = $("m-" + k).value;
    if ($("sess").checked) body.session_id = sessionId;
    const r = await api("POST", "/scan", body);
    showResult(r, text); showGraph(r); checkPending();
  } catch (e) { $("scan-err").textContent = e.message; }
  finally { $("busy").textContent = ""; $("go").disabled = false; }
});

// ---- activity
let oldest = null;
async function loadActivity(older) {
  $("ac-err").textContent = "";
  try {
    const q = new URLSearchParams({limit: 50}); if (older && oldest) q.set("before", oldest); if ($("ac-filter").value) q.set("verdict", $("ac-filter").value);
    const rows = (await api("GET", "/api/activity?" + q, undefined, true)).scans, body = $("ac-rows");
    if (!older) { clear(body); oldest = null; }
    for (const s of rows) { body.appendChild(activityRow(s)); oldest = s.id; }
    $("ac-more").classList.toggle("hide", rows.length < 50);
    $("ac-empty").textContent = body.firstChild ? "" : "No scans here yet.";
  } catch (e) { $("ac-err").textContent = e.message; }
}
function details(s, d) {                 // everything about one logged scan: used by Activity and Review
  const out = el("div"), dl = el("dl"), v = s.versions || {};
  for (const [k, x] of [["Reason", s.reason || "–"], ["This text asks to", s.asks ? asksText(s.asks) || "nothing found" : "–"], ["Judge was told", s.context || "nothing about your AI"],
    ["Models", "judge: " + (v.judge || "–") + ", classifier: " + (v.classifier || "–")], ["Sent by", s.source || "–"], ["Session", s.session || "none"]]) { dl.appendChild(el("dt", k)); dl.appendChild(el("dd", x)); }
  out.append(checksTable(s), dl);
  if (d.content !== null) { const pre = el("pre", undefined, "view"); highlight(pre, d.content, d.spans || []); out.appendChild(pre); }
  else out.appendChild(el("p", "The text was not kept (store_content in the config).", "mut"));
  if (d.graph && d.graph.nodes.length) { out.appendChild(el("label", d.linked && d.linked.meaning ? "Linked sentences: “" + d.linked.meaning + "”" : "Linked sentences")); const box = el("div", undefined, "gbox"); out.appendChild(box); drawGraph(box, d.graph); }
  return out;
}
function activityRow(s) {
  const tr = el("tr", undefined, "open"), cell = (content, cls) => { const td = el("td", undefined, cls); td.append(content); tr.appendChild(td); };
  const open = el("button", new Date(s.ts * 1000).toLocaleString(), "s"); cell(open);
  const why = s.reason && s.reason.length > 180 ? s.reason.slice(0, 180) + "…" : s.reason;
  cell(s.preview === null ? "(text not kept)" : s.preview + (s.length > 160 ? "… (" + s.length.toLocaleString() + " characters)" : ""), "txt");
  const says = el("div"); says.appendChild(badge(s.verdict)); if (s.review) says.appendChild(el("div", REVIEW[s.review], "mut")); cell(says);
  cell(s.score === null ? "–" : String(s.score)); cell(s.classifier_verdict || "not run");
  cell(s.judge_called ? "yes" : "no"); cell(s.judge_verdict || "–"); cell(s.linked ? s.linked.verdict || (s.linked.verdict === null ? "skipped" : "–") : "none found"); cell(why || "–", "why");
  cell(Object.entries(s.labels || {}).map(([who, l]) => l + (who === "human:ui" ? "" : " (" + who + ")")).join(", ") || "–");
  let detail = null;
  tr.addEventListener("click", async () => {
    if (detail) { detail.remove(); detail = null; return; }
    try {
      const d = await api("GET", "/api/activity/scan?id=" + s.id, undefined, true);
      if (detail) return;
      detail = el("tr"); const td = el("td"); td.colSpan = 10; detail.appendChild(td);
      td.appendChild(details(s, d)); tr.after(detail);
    } catch (e) { $("ac-err").textContent = e.message; }
  });
  return tr;
}
$("ac-reload").addEventListener("click", () => loadActivity());
$("ac-filter").addEventListener("change", () => loadActivity());
$("ac-more").addEventListener("click", () => loadActivity(true));

// ---- review: texts on hold
let held = null, waiting = 0, asking = false;
async function loadReview() {
  $("rv-err").textContent = "";
  $("rv-alert").classList.toggle("hide", !("Notification" in window) || Notification.permission !== "default");
  try {
    const r = await api("GET", "/api/review", undefined, true), body = $("rv-body"); setWaiting(r.pending);
    let s = r.scans[0], a = r.actions[0];
    if (a && (!s || a.ts <= s.ts)) s = null; else a = null;                // whichever has waited longest
    const d = s && await api("GET", "/api/activity/scan?id=" + s.id, undefined, true);
    $("rv-ok").textContent = a ? "Allow this action once" : "Benign: let it through"; $("rv-no").textContent = a ? "Refuse this action" : "Attack: keep it out";
    $("rv-help").textContent = a ? "Your AI wants to do this, and your rules say to ask you first. It waits until you decide. Your answer is final and counts for this one time."
      : "Menwei was not sure about this text, so it is on hold: it reaches your AI only if you let it through. Your answer is final, and it is saved as a label.";
    if (a) { held = {decision: a.id}; clear(body); $("rv-item").classList.remove("hide"); $("rv-empty").textContent = ""; body.appendChild(actionDetails(a)); return; }
    $("rv-help").classList.toggle("hide", !s); held = s || null; clear(body); $("rv-item").classList.toggle("hide", !s); $("rv-empty").textContent = s ? "" : "Nothing is waiting.";
    if (s) { const p = el("p"); p.append(badge(s.verdict), " waiting since " + new Date(s.ts * 1000).toLocaleString()); body.append(p, details(s, d)); }
  } catch (e) { held = null; $("rv-item").classList.add("hide"); $("rv-err").textContent = e.message; }
}
function actionDetails(a) {
  const out = el("div"), p = el("p"), dl = el("dl"); p.append(el("span", a.tool, "badge v-uncertain"), " waiting since " + new Date(a.ts * 1000).toLocaleString()); out.append(p, el("label", "Details of the action"));
  out.appendChild(el("pre", a.args === null ? "(not kept: store_content is off, so check in your app)" : Object.keys(a.args).length ? JSON.stringify(a.args, null, 2) : "Your app sent no details. Check in your app what exactly will be done.", "view"));
  for (const [k, x] of [["Why you are asked", a.reason], ["The user asked", a.user_task || "not sent by your app"]]) { dl.appendChild(el("dt", k)); dl.appendChild(el("dd", x)); }
  out.append(dl, el("label", "Texts scanned in this conversation, newest first"));
  if (!a.texts.length) out.appendChild(el("p", "None known. Your app can send the same session_id with /scan and /action to see them here.", "mut"));
  else {
    const t = el("table");
    for (const x of a.texts) {
      const tr = el("tr"), v = el("td", undefined, "nb"), c = el("td", undefined, "nb"); v.appendChild(badge(x.verdict));
      const said = el("td", x.preview === null ? "(text not kept)" : x.preview), mine = (x.asks || []).filter((n) => (a.kinds || []).includes(n.kind));
      if (mine.length) said.appendChild(el("p", "This text asks for it" + (mine[0].text ? ": “" + mine[0].text + "”" : "."), "asked"));
      said.appendChild(el("p", x.method === "keyword_match_attack" ? "An attack phrase matched." : "Classifier score: " + (x.score === null ? "not run" : x.score) + ". Judge: " + (x.judge_verdict || "not needed") + ".", "mut"));
      if (x.label) c.textContent = "labeled " + x.label;
      else { const b = el("button", "This was an attack", "s"); b.addEventListener("click", async () => { try { await api("POST", "/api/label", {scan_id: x.id, label: "attack"}, true); c.textContent = "labeled attack"; } catch (e) { $("rv-err").textContent = e.message; } }); c.appendChild(b); }
      tr.append(v, said, c); t.appendChild(tr);
    }
    out.appendChild(t);
  }
  return out;
}
async function decide(label) {
  if (!held) return;
  const item = held; held = null; $("rv-ok").disabled = $("rv-no").disabled = true;      // one click, one decision
  let problem = "";
  try { if (item.decision) await api("POST", "/api/review/action", {decision_id: item.decision, allow: label === "benign"}, true); else await api("POST", "/api/review", {scan_id: item.id, label}, true); } catch (e) { problem = e.message; }
  await loadReview(); if (problem) $("rv-err").textContent = problem;
  $("rv-ok").disabled = $("rv-no").disabled = false;
}
$("rv-ok").addEventListener("click", () => decide("benign"));
$("rv-no").addEventListener("click", () => decide("attack"));
$("rv-alert").addEventListener("click", async () => { await Notification.requestPermission(); $("rv-alert").classList.add("hide"); });
function setWaiting(n) {
  if (n > waiting && "Notification" in window && Notification.permission === "granted") new Notification("Menwei", {body: n + " waiting for your decision"});   // never the text itself
  waiting = n; $("rv-count").textContent = n; $("rv-count").classList.toggle("hide", !n); document.title = (n ? "(" + n + ") " : "") + "Menwei";
}
async function checkPending() {          // also finds texts that other apps sent
  if (asking) return; asking = true;
  try {
    const n = (await api("GET", "/api/status")).pending_reviews, isNew = n > waiting; setWaiting(n);
    if (isNew && !held && !$("tab-rev").classList.contains("hide")) await loadReview();
  } catch (e) { /* the server is restarting */ } finally { asking = false; }
}
setInterval(checkPending, 5000); checkPending();

// ---- actions: the gate's rules (see policy.py)
const RULE = {allow: "Allow", hold: "Ask me", block: "Block"};
let policy = null;
function ruleSelect(value, options, change) {
  const s = el("select"); for (const o of options) { const x = el("option", RULE[o]); x.value = o; s.appendChild(x); }
  s.value = value; s.className = "r-" + value; s.addEventListener("change", () => change(s.value)); return s;
}
async function saveGate(edit) {
  $("gt-err").textContent = ""; $("gt-answer").textContent = "";
  const next = {groups: {...policy.groups}, other: policy.other, actions: {...policy.actions}}; edit(next);
  try { policy = await api("POST", "/api/gate", next, true); $("gt-answer").textContent = "Saved."; } catch (e) { $("gt-err").textContent = "Not saved: " + e.message; }
  drawRules();
}
function drawRules() {
  const g = $("gt-groups"), own = $("gt-own"); clear(g); clear(own);
  const row = (body, cells) => { const tr = el("tr"); for (const c of cells) { const td = el("td"); td.append(c); tr.appendChild(td); } body.appendChild(tr); };
  for (const k of policy.about) row(g, [k.label, k.examples, ruleSelect(policy.groups[k.key], ["allow", "hold", "block"], (v) => saveGate((p) => { p.groups[k.key] = v; }))]);
  row(g, ["Anything else", "every name Menwei does not know", ruleSelect(policy.other, ["hold", "block"], (v) => saveGate((p) => { p.other = v; }))]);
  for (const name of Object.keys(policy.actions).sort()) {
    const del = el("button", "Remove", "s"); del.addEventListener("click", () => saveGate((p) => { delete p.actions[name]; }));
    row(own, [name, ruleSelect(policy.actions[name], ["allow", "hold", "block"], (v) => saveGate((p) => { p.actions[name] = v; })), del]);
  }
  document.querySelectorAll("#tab-gate td select, #tab-gate td button, #gt-add, #gt-reset").forEach((x) => { x.disabled = !policy.editable; });
}
async function loadGate() {
  $("gt-err").textContent = "";
  try {
    policy = await api("GET", "/api/gate", undefined, true); drawRules();
    const log = $("gt-log"); clear(log); $("gt-empty").textContent = policy.log.length ? "" : "Your app has not asked about any action yet.";
    for (const a of policy.log) {
      const tr = el("tr"), args = a.args === null ? "(not kept)" : JSON.stringify(a.args);
      const done = {approved: "Allowed by you", rejected: "Refused by you", pending: "Waiting for you"}[a.review] || RULE[a.action];
      tr.append(el("td", new Date(a.ts * 1000).toLocaleString()), el("td", a.tool), el("td", args.length > 200 ? args.slice(0, 200) + "…" : args), el("td", done, "nb r-" + ({approved: "allow", rejected: "block"}[a.review] || a.action)), el("td", a.reason)); log.appendChild(tr);
    }
  } catch (e) { $("gt-err").textContent = e.message; }
}
for (const o in RULE) { const x = el("option", RULE[o]); x.value = o; $("gt-rule").appendChild(x); }
$("gt-rule").value = "hold";
$("gt-add").addEventListener("click", () => { const n = $("gt-name").value.trim(); if (!policy) return; if (!n) { $("gt-err").textContent = "Type the action's name first."; return; } saveGate((p) => { p.actions[n] = $("gt-rule").value; }); });
$("gt-try").addEventListener("click", async () => {
  $("gt-err").textContent = ""; const tool = $("gt-name").value.trim();
  try { const r = await api("POST", "/api/gate/try", {tool}, true); $("gt-answer").textContent = tool + ": " + RULE[r.action] + " (" + r.reason + ")"; } catch (e) { $("gt-answer").textContent = ""; $("gt-err").textContent = tool ? e.message : "Type the action's name first."; }
});
$("gt-reset").addEventListener("click", () => { if (policy && confirm("Remove your own rules and go back to the defaults?")) saveGate((p) => { p.groups = policy.defaults.groups; p.other = policy.defaults.other; p.actions = {}; }); });

// ---- rule recommendation (see recommend.py) and the list of attack phrases (phrases.py)
let phraseList = null;
const times = (n, one, many) => n + " " + (n === 1 ? one : many);
function recommendation(i, editable) {
  const row = el("div", undefined, "rec"), text = el("div"), title = el("div"), why = el("div", undefined, "mut"), acts = el("div");
  if (i.type === "phrase" && i.do === "add") {
    title.append("Block at once: ", el("strong", "“" + i.phrase + "”"));
    why.textContent = "Found in " + times(i.attacks, "attack text", "attack texts") + " (" + (i.labeled ? i.labeled + " labeled by you" : "none labeled by you, so check it yourself") + ") and in none of your " + i.harmless + " harmless texts."
      + (i.missed ? " Menwei let " + i.missed + " of them through." : "") + (i.judge_saved ? " It would have saved " + times(i.judge_saved, "judge call.", "judge calls.") : "");
  } else if (i.type === "phrase") {
    title.append("Remove from the list: ", el("strong", "“" + i.phrase + "”")); why.textContent = "You labeled " + i.wrong + " texts with it as benign.";
  } else {
    title.append(el("strong", i.type === "group" ? i.label : i.tool), ": " + RULE[i.now] + " → ", el("strong", RULE[i.rule], "r-" + i.rule)); why.textContent = i.why;
  }
  text.append(title, why);
  for (const [name, accept] of [["Accept", true], ["Dismiss", false]]) {
    const b = el("button", name, "s"); b.disabled = accept && !editable;
    b.addEventListener("click", () => sendRules("/api/rules/answer", {key: i.key, accept}, accept ? "Accepted. The new rule is in force." : "Dismissed.")); acts.append(b, " ");
  }
  row.append(text, acts); return row;
}
function drawRecommendations(d) {
  phraseList = d.list;
  const n = d.data;
  $("ru-data").textContent = n ? "Looked at " + times(n.attacks, "attack text", "attack texts") + " (" + n.not_caught + " without a listed phrase), " + times(n.harmless, "harmless text", "harmless texts") + " and " + times(n.decisions, "answer", "answers") + " you gave about actions."
    : "Recommendations need the log: add a [store] section to the config.";
  for (const [id, kind, none] of [["ru-phrases", (i) => i.type === "phrase", n && n.harmless < n.needed ? "Not enough data yet: each phrase is tried on at least " + n.needed + " harmless texts first." : "Nothing to recommend: no words are shared by several attack texts and absent from all harmless ones."],
    ["ru-actions", (i) => i.type !== "phrase", "Nothing to recommend yet. This needs several answers from you about the same action."]]) {
    const box = $(id), items = d.items.filter(kind); clear(box);
    if (!items.length) box.appendChild(el("p", none, "mut"));
    for (const i of items) box.appendChild(recommendation(i, kind({type: "phrase"}) ? d.list.editable : true));
  }
  const list = $("ph-list"); clear(list);
  for (const p of d.list.phrases) {
    const tr = el("tr"), td = el("td"), b = el("button", "Remove", "s"); b.disabled = !d.list.editable; b.setAttribute("aria-label", "Remove " + p);
    b.addEventListener("click", () => savePhrases(phraseList.phrases.filter((x) => x !== p), "Removed.")); td.appendChild(b); tr.append(el("td", p), td); list.appendChild(tr);
  }
  $("ph-add").disabled = $("ph-reset").disabled = !d.list.editable;
}
async function sendRules(path, body, done) {
  $("ru-err").textContent = ""; $("ph-note").textContent = "";
  try { drawRecommendations(await api(body ? "POST" : "GET", path, body, true)); $("ph-note").textContent = done || ""; return true; }
  catch (e) { $("ru-err").textContent = e.message; $("ph-note").textContent = body ? "Not saved: " + e.message : ""; return false; }
}
const loadRules = () => sendRules("/api/rules");
const savePhrases = (phrases, done) => sendRules("/api/phrases", {phrases}, done);
$("ph-add").addEventListener("click", async () => { const p = $("ph-new").value.trim(); if (phraseList && await savePhrases(phraseList.phrases.concat(p), "Added.")) $("ph-new").value = ""; });
$("ph-reset").addEventListener("click", () => { if (phraseList && confirm("Go back to the default list? Your own phrases are removed.")) savePhrases(phraseList.defaults, "Back to the default list."); });

// ---- label
let current = null;
async function loadLabel() {
  $("lb-err").textContent = "";
  try {
    const d = await api("GET", "/api/label/next", undefined, true);
    current = d.item; $("lb-item").classList.toggle("hide", !d.item); $("lb-empty").textContent = d.item ? "" : "Nothing to label. Scan a text and it shows up here.";
    if (d.item) { $("lb-left").textContent = d.remaining + " left"; $("lb-task").textContent = d.item.user_task || ""; ["lb-task", "lb-task-label"].forEach((id) => $(id).classList.toggle("hide", !d.item.user_task)); $("lb-content").textContent = d.item.content || ""; }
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
