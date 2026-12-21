"use strict";
/* Cyber7 desktop UI. No external resources: works fully offline. */
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function h(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") e.className = v;
    else if (k === "html") e.innerHTML = v;
    else if (k === "value") e.value = v;
    else if (k.startsWith("on")) e.addEventListener(k.slice(2), v);
    else if (v === true) e.setAttribute(k, "");
    else if (v !== false && v != null) e.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c.nodeType ? c : document.createTextNode(c));
  return e;
}
const store = {
  get(k, d) { try { const v = localStorage.getItem(k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch {} },
};
let toastT;
function toast(t) { const el = $("#toast"); el.textContent = t; el.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => (el.hidden = true), 2400); }
const copy = async t => { try { await navigator.clipboard.writeText(t); toast("Copied"); } catch { toast("Copy failed"); } };
const fmtMs = ms => (ms >= 1000 ? (ms / 1000).toFixed(1) + " s" : ms + " ms");
async function saveFile(name, text) {
  if (window.pywebview?.api?.save_text) { const r = await window.pywebview.api.save_text(name, text); if (r) toast("Saved " + r); return; }
  const a = h("a", { href: URL.createObjectURL(new Blob([text], { type: "text/plain" })), download: name });
  document.body.append(a); a.click(); a.remove();
}

/* ------------------------------------------------------------------ api */
let TOKEN = "";
try { TOKEN = sessionStorage.getItem("c7t") || ""; } catch {}
{
  const m = /[#&]t=([^&]+)/.exec(location.hash);
  if (m) { TOKEN = decodeURIComponent(m[1]); try { sessionStorage.setItem("c7t", TOKEN); } catch {} history.replaceState(null, "", location.pathname); }
}
async function api(path, { method = "GET", json, body, headers = {}, key } = {}) {
  const hd = { Authorization: "Bearer " + TOKEN, ...headers };
  if (key) hd["X-Provider-Key"] = key;
  if (json !== undefined) { hd["Content-Type"] = "application/json"; body = JSON.stringify(json); }
  let r;
  try { r = await fetch(path, { method, headers: hd, body }); } catch { throw new Error("Cannot reach the Cyber7 engine."); }
  if (r.status === 401 && r.headers.get("X-Cyber7-Session")) { $("#gate").hidden = false; throw new Error("Session expired."); }
  let data = null; try { data = await r.json(); } catch {}
  if (!r.ok) throw new Error(data && typeof data.detail === "string" ? data.detail : data?.detail?.[0]?.msg || `Request failed (${r.status})`);
  return data;
}
const post = (p, json, opt) => api(p, { method: "POST", json, ...opt });

/* ---------------------------------------------------------------- state */
let ST = null, S = null, KEYS = {}, KEYS_SAVED = {}, CHAT = store.get("c7chat", []), ACTION = "", BUSY = false;
try { KEYS = JSON.parse(sessionStorage.getItem("c7keys") || "{}"); } catch {}
let saveT;
function saveSettings() { clearTimeout(saveT); saveT = setTimeout(() => api("/api/settings", { method: "PUT", json: S }).catch(e => toast(e.message)), 350); }
const provInfo = id => ST.providers.find(p => p.id === id);
function engineReady() {
  if (S.provider === "local") return !!ST.local.active;
  const p = provInfo(S.provider);
  return !p.needs_key || !!(KEYS[S.provider] || KEYS_SAVED[S.provider] || p.server_key);
}

/* ------------------------------------------------------------- navigation */
const TITLES = { console: "Console", tools: "Tools", findings: "Findings", kb: "Knowledge", models: "Models" };
function go(page) {
  $$(".nav").forEach(b => b.classList.toggle("on", b.dataset.page === page));
  $$(".page").forEach(p => p.classList.toggle("on", p.id === "p-" + page));
  $("#title").textContent = TITLES[page];
  if (page === "findings") loadFindings();
  if (page === "kb") loadKb();
  if (page === "models") loadLocal();
  if (page === "tools" && !$("#toolPane").children.length) openTool("ioc");
}
function setMode(m) {
  S.mode = m; document.body.dataset.mode = m;
  $$("#modeSeg button").forEach(b => b.classList.toggle("on", b.dataset.mode === m));
  if (!ST.modes[m].actions.includes(ACTION)) ACTION = "";
  drawActions(); drawHero(); saveSettings();
}
function drawEngineChip() {
  const p = S.provider === "local" ? null : provInfo(S.provider);
  $("#engineTxt").textContent = S.provider === "local" ? (ST.local.active ? "Local · " + ST.local.active.replace(/\.gguf$/i, "").slice(0, 28) : "No model loaded") : `${p.label.split(" (")[0]} · ${S.models[S.provider] || p.default_model || "?"}`;
  $(".dot", $("#engineChip")).classList.toggle("ok", engineReady());
  $("#kbChip").textContent = `KB ${ST.kb.chunks.toLocaleString()} · ATT&CK ${ST.attack.version}`;
  $("#ver").textContent = "v" + ST.version;
  const n = ST.workspace.findings; const c = $("#navCount"); c.hidden = !n; c.textContent = n;
}

/* ---------------------------------------------------------------- console */
function md(src) {
  const code = [];
  const t = esc(src).replace(/```[\w-]*\n?([\s\S]*?)```/g, (_, c) => { code.push(c.replace(/\n$/, "")); return `\u0000${code.length - 1}\u0000`; });
  const inl = s => s.replace(/`([^`\n]+)`/g, "<code>$1</code>").replace(/\*\*([^*\n]+)\*\*/g, "<b>$1</b>").replace(/(^|[^*\w])\*([^*\s][^*\n]*)\*/g, "$1<i>$2</i>").replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, "$1 <code>$2</code>");
  const out = [], lines = t.split("\n"); let i = 0;
  while (i < lines.length) {
    const l = lines[i];
    let m;
    if (/^\s*\u0000\d+\u0000\s*$/.test(l)) { out.push(l.trim()); i++; }
    else if ((m = /^(#{1,4})\s+(.*)$/.exec(l))) { out.push(`<h4>${inl(m[2])}</h4>`); i++; }
    else if (/^\s*[-*•]\s+/.test(l)) { const it = []; while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) it.push(`<li>${inl(lines[i++].replace(/^\s*[-*•]\s+/, ""))}</li>`); out.push(`<ul>${it.join("")}</ul>`); }
    else if (/^\s*\d+[.)]\s+/.test(l)) { const it = []; while (i < lines.length && /^\s*\d+[.)]\s+/.test(lines[i])) it.push(`<li>${inl(lines[i++].replace(/^\s*\d+[.)]\s+/, ""))}</li>`); out.push(`<ol>${it.join("")}</ol>`); }
    else if (/^\s*\|.*\|\s*$/.test(l)) {
      const rows = []; while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) rows.push(lines[i++].trim().slice(1, -1).split("|").map(c => c.trim()));
      const body = rows.filter(r => !r.every(c => /^:?-{2,}:?$/.test(c)));
      out.push("<table>" + body.map((r, k) => "<tr>" + r.map(c => (k ? `<td>${inl(c)}</td>` : `<th>${inl(c)}</th>`)).join("") + "</tr>").join("") + "</table>");
    }
    else if (!l.trim()) i++;
    else {
      const p = [];
      while (i < lines.length && lines[i].trim() && !/^(#{1,4}\s|\s*[-*•]\s|\s*\d+[.)]\s|\s*\|)/.test(lines[i]) && !/\u0000\d+\u0000/.test(lines[i])) p.push(lines[i++]);
      if (p.length) out.push(`<p>${inl(p.join("<br>"))}</p>`); else i++;
    }
  }
  return out.join("\n").replace(/\u0000(\d+)\u0000/g, (_, n) => `<pre><code>${code[n]}</code><button class="btn sm cp" type="button">Copy</button></pre>`);
}
const stageClass = s => (s.ok === false ? "bad" : s.stage === "screen" ? "warn" : s.stage === "model" ? "ok" : "");
function renderMsg(m) {
  if (m.role === "user") return h("div", { class: "msg user" }, m.content);
  const d = h("div", { class: "msg bot" + (m.error ? " err" : "") });
  d.append(h("div", { class: "md", html: m.error ? esc(m.content) : md(m.content) }));
  if (m.meta) {
    const tr = h("div", { class: "trace" });
    m.meta.trace.forEach(s => tr.append(h("span", { class: "pill " + stageClass(s), title: s.detail }, `${s.stage}: ${s.detail.length > 70 ? s.detail.slice(0, 68) + "…" : s.detail}${s.ms ? " · " + fmtMs(s.ms) : ""}`)));
    d.append(tr);
    if (m.meta.fallback_used) d.append(h("div", { class: "pill warn", style: "margin-top:8px;display:inline-block" }, `Online provider failed (${(m.meta.attempts.find(a => !a.ok)?.error || "").slice(0, 140)}) — answered offline by ${m.meta.model_used}`));
    if (m.meta.flags?.length) d.append(h("div", { class: "pill warn", style: "margin-top:8px;display:inline-block" }, "Prompt-injection pattern in input: treated as data"));
    if (m.meta.tools?.length) d.append(h("details", { class: "d" }, h("summary", {}, `Tool results (${m.meta.tools.length})`), h("pre", {}, m.meta.tools.map(t => (t.ok ? "✓ " : "✗ ") + t.summary).join("\n"))));
    if (m.meta.sources?.length) d.append(h("details", { class: "d" }, h("summary", {}, `Sources (${m.meta.sources.length})`), h("pre", {}, m.meta.sources.map(s => `[${s.source}] ${s.heading}`).join("\n"))));
  }
  if (!m.error) d.append(h("div", { class: "mact" }, h("button", { onclick: () => copy(m.content) }, "Copy"), h("button", { onclick: () => editFinding(draftFromAnswer(m.content)) }, "Save as finding")));
  return d;
}
function drawThread() {
  const t = $("#thread"); t.innerHTML = "";
  if (!CHAT.length) { t.append(heroEl()); return; }
  CHAT.forEach(m => t.append(renderMsg(m)));
  t.scrollTop = t.scrollHeight;
}
function heroEl() {
  const off = S.mode === "offense";
  const qs = off ? ["Plan recon for the in-scope hosts", "Explain T1558.003 and how to test for it", "What does CVE-2021-44228 let an attacker do?"]
    : ["How do I detect T1003.001?", "Write a Sigma rule for suspicious PowerShell encoded commands", "Harden SSH on Ubuntu 24.04"];
  return h("div", { class: "hero", id: "hero" }, h("h2", {}, off ? "Offense console" : "Defense console"),
    h("div", {}, engineReady() ? (off ? "Authorised testing only. Scope comes from the Findings tab." : "Paste alerts, logs or artefacts. Decoders and lookups run automatically.") : "No engine ready: load a GGUF model or add an API key in Models."),
    h("div", { class: "qs" }, qs.map(q => h("button", { class: "chip", onclick: () => { $("#msg").value = q; $("#msg").focus(); } }, q)), !engineReady() ? h("button", { class: "chip", onclick: () => go("models") }, "Open Models") : null));
}
function drawHero() { if (!CHAT.length) drawThread(); }
function drawActions() {
  const box = $("#actions"); box.innerHTML = "";
  ST.modes[S.mode].actions.forEach(a => box.append(h("button", { class: "chip tog" + (a === ACTION ? " on" : ""), onclick: () => { ACTION = ACTION === a ? "" : a; drawActions(); } }, a)));
}
function draftFromAnswer(text) {
  const first = (text.split("\n").find(l => l.trim()) || "Finding").replace(/^#+\s*|\*\*/g, "").trim().slice(0, 100);
  return { title: first, description: text, attack_ids: [...new Set(text.match(/\bT\d{4}(?:\.\d{3})?\b/g) || [])].slice(0, 12), severity: "Medium", source: "console" };
}
async function send() {
  if (BUSY) return;
  const message = $("#msg").value.trim(), evidence = $("#evidence").value;
  if (!message && !evidence.trim() && !ACTION) return;
  const history = CHAT.filter(m => !m.error).slice(-12).map(m => ({ role: m.role, content: m.content.slice(0, 6000) }));
  CHAT.push({ role: "user", content: (ACTION ? `[${ACTION}] ` : "") + (message || "(evidence only)") });
  $("#msg").value = ""; BUSY = true; $("#send").disabled = true; $("#send").textContent = "…";
  drawThread();
  $("#thread").append(h("div", { class: "msg bot" }, h("span", { class: "pill" }, "working…"))); $("#thread").scrollTop = 1e9;
  try {
    const r = await post("/api/chat", {
      message, history, mode: S.mode, action: ACTION, evidence, provider: S.provider, model: S.models[S.provider] || "", base_url: S.base_urls[S.provider] || null,
      temperature: S.temperature, fallback_local: S.fallback_local, use_tools: S.use_tools, use_kb: S.use_kb,
    }, { key: KEYS[S.provider] });
    CHAT.push({ role: "assistant", content: r.answer, meta: { trace: r.trace, tools: r.tools, sources: r.sources.map(s => ({ source: s.source, heading: s.heading })), flags: r.input_flags, attempts: r.attempts, fallback_used: r.fallback_used, model_used: r.model_used } });
    if (r.fallback_used) loadLocal(true);
  } catch (e) { CHAT.push({ role: "assistant", content: e.message, error: true }); }
  CHAT = CHAT.slice(-80); store.set("c7chat", CHAT);
  BUSY = false; $("#send").disabled = false; $("#send").textContent = "Send"; drawThread();
}
function toConsole(text, action) {
  $("#evidence").value = text.slice(0, 30000); $("#evidence").hidden = false; $("#evBtn").classList.add("on");
  if (action && ST.modes[S.mode].actions.includes(action)) { ACTION = action; drawActions(); }
  go("console"); $("#msg").focus();
}

/* ------------------------------------------------------------------ tools */
const out = () => h("div", { class: "result" });
const kv = obj => h("dl", { class: "kv" }, Object.entries(obj).flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]));
const sev = s => h("span", { class: "sev " + s }, s);
const tagBtn = (t, fn) => h("span", { class: "tag", title: "Click", onclick: fn || (() => copy(t)) }, t);
const toolAction = () => (S.mode === "defense" ? "Triage" : "Analyze output");
async function run(btn, box, fn) {
  btn.disabled = true; box.innerHTML = "";
  try { await fn(box); } catch (e) { box.append(h("div", { class: "msgline bad" }, e.message)); }
  btn.disabled = false;
}
function textTool(label, ph, endpoint, render) {
  return pane => {
    const ta = h("textarea", { placeholder: ph, spellcheck: "false" }), res = out();
    const go = h("button", { class: "btn primary", onclick: () => run(go, res, async b => render(b, await post(endpoint, { text: ta.value }), ta.value)) }, label);
    pane.append(ta, h("div", { class: "row", style: "margin:10px 0" }, go), res);
  };
}
const TOOLS = [
  { id: "ioc", title: "Indicators", tag: "IOCs, defang", build: textTool("Extract", "Paste any text: logs, report, email…", "/api/tools/ioc", (b, r, src) => {
    b.append(h("div", { class: "msgline" }, r.total ? Object.entries(r.counts).map(([k, v]) => `${k} ${v}`).join(" · ") : "Nothing found."));
    for (const k of ["url", "domain", "ipv4", "ipv6", "email", "md5", "sha1", "sha256", "sha512", "cve", "attack"]) if (r[k].length) b.append(h("div", {}, h("div", { class: "hint", style: "margin:8px 0 2px" }, k.toUpperCase()), r[k].map(v => tagBtn(v))));
    if (r.defanged.length) b.append(h("div", { class: "row", style: "margin-top:12px" }, h("button", { class: "btn", onclick: () => copy(r.defanged.join("\n")) }, "Copy defanged list"), h("button", { class: "btn", onclick: () => toConsole(src, toolAction()) }, "Analyse in Console")));
  }) },
  { id: "decode", title: "Decode", tag: "peel layers", build: pane => {
    const ta = h("textarea", { placeholder: "Base64, hex, URL-encoded, gzip, PowerShell -enc… layers are peeled automatically", spellcheck: "false" }), res = out();
    const auto = h("button", { class: "btn primary", onclick: () => run(auto, res, async b => {
      const r = await post("/api/tools/decode", { text: ta.value });
      b.append(h("div", { class: "msgline " + (r.layers ? "ok" : "") }, r.layers ? `${r.layers} layer(s): ` + r.steps.map(s => s.method).join(" → ") : "No encoding recognised."), h("pre", { class: "out" }, r.final));
      const c = r.iocs?.counts; if (c && Object.keys(c).length) b.append(h("div", { class: "msgline" }, "Found: " + Object.entries(c).map(([k, v]) => `${k} ${v}`).join(" · ")));
      b.append(h("button", { class: "btn", onclick: () => toConsole(r.final, toolAction()) }, "Analyse in Console"));
    }) }, "Auto-peel");
    const sel = h("select", { style: "width:auto" }, ["base64", "base64url", "hex", "url", "rot13", "utf16le_b64", "defang"].map(m => h("option", {}, m)));
    const man = dec => () => run(auto, res, async b => b.append(h("pre", { class: "out" }, (await post("/api/tools/convert", { method: sel.value, text: ta.value, decode: dec })).result)));
    pane.append(ta, h("div", { class: "row", style: "margin:10px 0" }, auto, sel, h("button", { class: "btn", onclick: man(true) }, "Decode"), h("button", { class: "btn", onclick: man(false) }, "Encode")), res);
  } },
  { id: "hash", title: "Hashes", tag: "compute, identify", build: pane => {
    const ta = h("textarea", { placeholder: "Text to hash, or a hash / shadow / Kerberos line to identify", spellcheck: "false", style: "min-height:70px" }), res = out(), file = h("input", { type: "file" });
    const go = h("button", { class: "btn primary", onclick: () => run(go, res, async b => {
      const r = await post("/api/tools/hash", { text: ta.value });
      b.append(kv(r.digests), h("div", { class: "hint", style: "margin-top:10px" }, "IDENTIFY INPUT"));
      b.append(r.identify.candidates.length ? h("table", { class: "t" }, h("tr", {}, h("th", {}, "Type"), h("th", {}, "hashcat -m")), r.identify.candidates.map(c => h("tr", {}, h("td", {}, c.type), h("td", { class: "mono" }, c.hashcat_mode || "-")))) : h("div", { class: "msgline" }, "Not a known hash format."));
    }) }, "Hash & identify");
    const fb = h("button", { class: "btn", onclick: () => file.files[0] && run(fb, res, async b => { const r = await api("/api/tools/hash-file", { method: "PUT", body: file.files[0] }); b.append(kv({ size: r.size.toLocaleString() + " bytes", md5: r.md5, sha1: r.sha1, sha256: r.sha256 })); }) }, "Hash file");
    pane.append(ta, h("div", { class: "row", style: "margin:10px 0" }, go), h("div", { class: "row" }, file, fb), res);
  } },
  { id: "jwt", title: "JWT", tag: "decode, weaknesses", build: textTool("Inspect", "eyJhbGciOi…", "/api/tools/jwt", (b, r) => {
    b.append(h("pre", { class: "out" }, JSON.stringify(r.header, null, 2) + "\n" + JSON.stringify(r.payload, null, 2)), r.issues.length ? h("table", { class: "t" }, r.issues.map(i => h("tr", {}, h("td", {}, sev(i.severity)), h("td", {}, i.issue)))) : h("div", { class: "msgline ok" }, "No obvious issues. Signature is NOT verified."));
  }) },
  { id: "headers", title: "HTTP headers", tag: "security audit", build: textTool("Audit", "HTTP/1.1 200 OK\nServer: …", "/api/tools/headers", (b, r) => {
    b.append(h("div", { class: "row" }, h("span", { class: "score" }, r.grade), h("span", { class: "hint" }, `${r.score}% · ${r.header_count} headers`)), h("table", { class: "t" }, r.checks.map(c => h("tr", {}, h("td", {}, sev(c.status)), h("td", {}, c.header), h("td", {}, c.detail, c.fix ? h("div", { class: "hint mono", style: "margin:2px 0 0" }, c.fix) : null)))));
  }) },
  { id: "sigma", title: "Sigma lint", tag: "validate rules", build: pane => {
    const ta = h("textarea", { placeholder: "title: …\nlogsource: …\ndetection: …", spellcheck: "false", style: "min-height:240px" }), res = out();
    const go = h("button", { class: "btn primary", onclick: () => run(go, res, async b => {
      const r = await post("/api/tools/sigma", { text: ta.value });
      b.append(h("div", { class: "msgline " + (r.valid ? "ok" : "bad") }, r.valid ? "Valid Sigma structure." : "Rule has errors."));
      if (r.issues.length) b.append(h("table", { class: "t" }, r.issues.map(i => h("tr", {}, h("td", {}, sev(i.level)), h("td", {}, i.message)))));
      if (r.techniques.length) b.append(h("div", { style: "margin-top:8px" }, r.techniques.map(t => tagBtn(`${t} ${r.technique_names[t]}`, async () => { await openTool("attack"); $("#atq").value = t; $("#atgo").click(); }))));
    }) }, "Lint");
    const last = h("button", { class: "btn", onclick: () => { const m = [...CHAT].reverse().map(c => /```(?:ya?ml)?\n([\s\S]*?title:[\s\S]*?)```/.exec(c.content)).find(Boolean); if (m) ta.value = m[1]; else toast("No Sigma rule in Console history"); } }, "Load last rule from Console");
    pane.append(ta, h("div", { class: "row", style: "margin:10px 0" }, go, last), res);
  } },
  { id: "cvss", title: "CVSS 3.1", tag: "score calculator", build: pane => {
    const M = { AV: ["N", "A", "L", "P"], AC: ["L", "H"], PR: ["N", "L", "H"], UI: ["N", "R"], S: ["U", "C"], C: ["H", "L", "N"], I: ["H", "L", "N"], A: ["H", "L", "N"] };
    const sels = {}, res = out(), vec = h("input", { class: "mono", value: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" });
    const row = h("div", { class: "row vec" });
    for (const [k, v] of Object.entries(M)) { sels[k] = h("select", { onchange: () => { vec.value = "CVSS:3.1/" + Object.keys(M).map(x => `${x}:${sels[x].value}`).join("/"); calc(); } }, v.map(o => h("option", {}, o))); row.append(h("label", { class: "inline" }, k, sels[k])); }
    async function calc() {
      res.innerHTML = "";
      try {
        const r = await post("/api/tools/cvss", { text: vec.value });
        res.append(h("div", { class: "row" }, h("span", { class: "score" }, r.score.toFixed(1)), sev(r.severity === "None" ? "Info" : r.severity), h("span", { class: "hint" }, `exploitability ${r.exploitability} · impact ${r.impact}`)), kv(r.metrics),
          h("button", { class: "btn", onclick: () => editFinding({ cvss_vector: r.vector, cvss_score: r.score, severity: r.severity === "None" ? "Info" : r.severity }) }, "New finding with this score"));
      } catch (e) { res.append(h("div", { class: "msgline bad" }, e.message)); }
    }
    vec.addEventListener("change", () => { const m = Object.fromEntries([...vec.value.matchAll(/(AV|AC|PR|UI|S|C|I|A):([A-Z])/g)].map(x => [x[1], x[2]])); for (const k in M) if (m[k] && M[k].includes(m[k])) sels[k].value = m[k]; calc(); });
    for (const k in M) sels[k].value = vec.value.match(new RegExp(`${k}:([A-Z])`))[1];
    pane.append(row, h("label", { style: "margin-top:10px" }, "Vector", vec), res); calc();
  } },
  { id: "attack", title: "ATT&CK", tag: "offline matrix", build: pane => {
    const q = h("input", { id: "atq", placeholder: "T1003.001, or keywords: kerberoasting, lsass, dll side-loading" }), res = out(), det = out();
    const goBtn = h("button", { id: "atgo", class: "btn primary", onclick: () => run(goBtn, res, async b => {
      const r = await api("/api/intel/attack?q=" + encodeURIComponent(q.value)); det.innerHTML = "";
      b.append(r.results.length ? h("table", { class: "t" }, r.results.map(t => h("tr", { style: "cursor:pointer", onclick: () => show(t.id) }, h("td", { class: "mono" }, t.id), h("td", {}, t.name), h("td", { class: "hint" }, t.tactics.join(", "))))) : h("div", { class: "msgline" }, "No match."));
      if (r.results.length === 1) await show(r.results[0].id);
    }) }, "Search");
    q.addEventListener("keydown", e => e.key === "Enter" && goBtn.click());
    async function show(id) {
      det.innerHTML = ""; const t = await api("/api/intel/attack/" + id);
      det.append(h("h2", { style: "margin-top:16px" }, `${t.id} ${t.name}`), kv({ Tactics: t.tactics.join(", "), Platforms: t.platforms.join(", "), "Used by": t.groups.join(", ") || "-", Software: t.software.join(", ") || "-" }), h("p", {}, t.description),
        t.detection.length ? h("div", {}, h("div", { class: "hint" }, "DETECTION"), t.detection.map(d => h("p", {}, h("b", {}, d.strategy), d.note ? " — " + d.note : ""))) : null,
        t.mitigations.length ? h("div", {}, h("div", { class: "hint" }, "MITIGATIONS"), h("ul", {}, t.mitigations.map(m => h("li", {}, h("b", {}, m.name), " — " + m.how)))) : null,
        h("button", { class: "btn", onclick: () => { go("console"); $("#msg").value = `Explain ${t.id} (${t.name}) and how to ` + (S.mode === "defense" ? "detect it." : "test for it safely."); $("#msg").focus(); } }, "Ask in Console"));
    }
    pane.append(h("div", { class: "row nowrap" }, q, goBtn), res, det);
  } },
  { id: "cve", title: "CVE", tag: "NVD + KEV", build: pane => {
    const q = h("input", { placeholder: "CVE-2021-44228" }), res = out();
    const goBtn = h("button", { class: "btn primary", onclick: () => run(goBtn, res, async b => {
      const r = await api("/api/intel/cve/" + encodeURIComponent(q.value.trim())), c = r.cvss || {};
      b.append(h("div", { class: "row" }, h("span", { class: "score" }, c.score ?? "n/a"), c.severity ? sev(c.severity[0] + c.severity.slice(1).toLowerCase()) : null, r.kev ? sev("Critical") : null, r.kev ? h("b", {}, "CISA KEV") : null, h("span", { class: "hint" }, "source: " + r.source)),
        kv({ ID: r.id, Vector: c.vector || "-", Weakness: (r.cwe || []).join(", ") || "-", Published: (r.published || "").slice(0, 10), "KEV due": r.kev_due ? r.kev_due.slice(0, 10) : "-" }), h("p", {}, r.description), h("div", {}, (r.references || []).map(u => tagBtn(u))),
        h("button", { class: "btn", style: "margin-top:10px", onclick: () => { go("console"); $("#msg").value = `Assess ${r.id}`; ACTION = S.mode === "offense" ? "CVE assessment" : ""; drawActions(); $("#msg").focus(); } }, "Assess in Console"));
    }) }, "Look up");
    q.addEventListener("keydown", e => e.key === "Enter" && goBtn.click());
    pane.append(h("div", { class: "row nowrap" }, q, goBtn), res);
  } },
  { id: "recon", title: "Scope & recon", tag: "TCP connect scan", build: async pane => {
    const w = await api("/api/workspace"), entries = w.meta.scope.split("\n").map(x => x.trim()).filter(Boolean);
    const tg = h("textarea", { placeholder: "Targets: IP, host or CIDR (max 64 hosts), one per line", style: "min-height:80px", spellcheck: "false" }), ports = h("input", { value: "top", title: "top, or e.g. 22,80,443,8000-8100" }), res = out();
    const auth = h("input", { type: "checkbox", style: "width:auto" }), ban = h("input", { type: "checkbox", style: "width:auto", checked: true });
    const chk = h("button", { class: "btn", onclick: () => run(chk, res, async b => { const r = await post("/api/tools/scope-check", { text: tg.value }); b.append(h("table", { class: "t" }, r.targets.map(t => h("tr", {}, h("td", {}, sev(t.in_scope ? "pass" : "fail")), h("td", { class: "mono" }, t.target), h("td", {}, t.reason))))); }) }, "Check scope");
    const scan = h("button", { class: "btn primary", onclick: () => run(scan, res, async b => {
      b.append(h("div", { class: "msgline" }, "Scanning…"));
      const r = await post("/api/tools/scan", { targets: tg.value, ports: ports.value, authorized: auth.checked, banners: ban.checked }); b.innerHTML = "";
      b.append(h("div", { class: "msgline" }, `${r.hosts_scanned} host(s) · ${r.ports_per_host} port(s) · ${r.seconds}s${r.timed_out ? " (timed out)" : ""}`));
      if (r.open.length) b.append(h("table", { class: "t" }, h("tr", {}, ["Host", "Port", "Service", "Banner"].map(x => h("th", {}, x))), r.open.map(o => h("tr", {}, h("td", { class: "mono" }, o.host), h("td", { class: "mono" }, o.port), h("td", {}, o.service), h("td", { class: "mono" }, o.banner)))),
        h("button", { class: "btn", style: "margin-top:10px", onclick: () => toConsole(r.open.map(o => `${o.host}:${o.port} ${o.service} ${o.banner}`).join("\n"), "Analyze output") }, "Analyse in Console"));
      else b.append(h("div", { class: "msgline" }, "No open ports found."));
      r.skipped.forEach(s => b.append(h("div", { class: "msgline bad" }, `Skipped ${s.target}: ${s.reason}`)));
    }) }, "Scan");
    pane.append(h("div", { class: "msgline " + (entries.length ? "" : "bad") }, entries.length ? `Scope: ${entries.length} entr${entries.length === 1 ? "y" : "ies"} (edit in Findings)` : "Scope is empty. Define it in Findings before scanning."), tg,
      h("div", { class: "row", style: "margin:8px 0" }, h("label", { class: "inline" }, "Ports", ports), h("label", { class: "inline" }, ban, "Banners")),
      h("label", { class: "inline" }, auth, "I am authorised to test these targets"), h("div", { class: "row", style: "margin:10px 0" }, chk, scan), res);
  } },
];
function drawToolList() {
  const l = $("#toolList"); l.innerHTML = "";
  TOOLS.forEach(t => l.append(h("button", { "data-tool": t.id, onclick: () => openTool(t.id) }, t.title, h("small", {}, t.tag))));
}
async function openTool(id) {
  if (!$("#p-tools").classList.contains("on")) { $$(".nav").forEach(b => b.classList.toggle("on", b.dataset.page === "tools")); $$(".page").forEach(p => p.classList.toggle("on", p.id === "p-tools")); $("#title").textContent = "Tools"; }
  const t = TOOLS.find(x => x.id === id); $$("#toolList button").forEach(b => b.classList.toggle("on", b.dataset.tool === id));
  const p = $("#toolPane"); p.innerHTML = ""; p.append(h("h2", {}, t.title)); await t.build(p);
}

/* --------------------------------------------------------------- findings */
let WS = { meta: {}, findings: [] };
async function loadFindings() {
  WS = await api("/api/workspace");
  for (const [id, k] of [["wName", "name"], ["wClient", "client"], ["wTester", "tester"], ["wScope", "scope"]]) if (document.activeElement !== $("#" + id)) $("#" + id).value = WS.meta[k] || "";
  ST.workspace.findings = WS.findings.length; drawEngineChip();
  const l = $("#findList"); l.innerHTML = "";
  if (!WS.findings.length) l.append(h("div", { class: "empty" }, "No findings yet. Save one from the Console, or create it here."));
  WS.findings.forEach(f => l.append(h("div", { class: "find " + f.severity }, sev(f.severity), h("div", { class: "t" }, h("b", {}, f.title), h("span", {}, [f.asset, f.cvss_score != null ? "CVSS " + f.cvss_score : "", f.status, (f.attack_ids || []).join(" ")].filter(Boolean).join(" · "))),
    h("button", { class: "btn sm", onclick: () => editFinding(f) }, "Edit"), h("button", { class: "btn sm", onclick: async () => { if (confirm("Delete this finding?")) { await api("/api/findings/" + f.id, { method: "DELETE" }); loadFindings(); } } }, "Delete"))));
}
let metaT;
function saveMeta() { clearTimeout(metaT); metaT = setTimeout(() => api("/api/workspace/meta", { method: "PUT", json: { name: $("#wName").value, client: $("#wClient").value, tester: $("#wTester").value, scope: $("#wScope").value } }).catch(e => toast(e.message)), 400); }
function editFinding(f = {}) {
  const d = $("#dialog"), isNew = !f.id;
  const F = {
    title: h("input", { value: f.title || "" }), severity: h("select", {}, ST.severities.map(s => h("option", { selected: (f.severity || "Medium") === s }, s))), status: h("select", {}, ST.statuses.map(s => h("option", { selected: (f.status || "Open") === s }, s))),
    asset: h("input", { value: f.asset || "" }), vector: h("input", { class: "mono", value: f.cvss_vector || "", placeholder: "CVSS:3.1/AV:N/…" }), attack: h("input", { class: "mono", value: (f.attack_ids || []).join(", "), placeholder: "T1190, T1059.001" }),
    description: h("textarea", { rows: 7 }, f.description || ""), evidence: h("textarea", { rows: 4, class: "mono" }, f.evidence || ""), remediation: h("textarea", { rows: 4 }, f.remediation || ""),
  };
  let score = f.cvss_score ?? null; const sc = h("span", { class: "hint" }, score != null ? "CVSS " + score : "");
  const calc = h("button", { class: "btn sm", onclick: async () => { try { const r = await post("/api/tools/cvss", { text: F.vector.value }); score = r.score; F.vector.value = r.vector; sc.textContent = `CVSS ${r.score} ${r.severity}`; if (r.severity !== "None") F.severity.value = r.severity; } catch (e) { toast(e.message); } } }, "Score");
  d.innerHTML = ""; d.append(h("h3", {}, isNew ? "New finding" : "Edit finding"), h("label", {}, "Title", F.title),
    h("div", { class: "grid3" }, h("label", {}, "Severity", F.severity), h("label", {}, "Status", F.status), h("label", {}, "Asset", F.asset)),
    h("label", {}, "CVSS 3.1 vector ", sc, h("div", { class: "row nowrap" }, F.vector, calc)), h("label", {}, "ATT&CK IDs", F.attack), h("label", {}, "Description", F.description), h("label", {}, "Evidence", F.evidence), h("label", {}, "Remediation", F.remediation),
    h("div", { class: "row" }, h("div", { class: "grow" }), h("button", { class: "btn", onclick: () => ($("#modal").hidden = true) }, "Cancel"), h("button", { id: "saveFinding", class: "btn primary", onclick: async () => {
      const body = { title: F.title.value || "Untitled finding", severity: F.severity.value, status: F.status.value, asset: F.asset.value, cvss_vector: F.vector.value, cvss_score: score, attack_ids: F.attack.value.split(/[ ,]+/).filter(Boolean),
        description: F.description.value, evidence: F.evidence.value, remediation: F.remediation.value, source: f.source || "manual" };
      try { await (isNew ? post("/api/findings", body) : api("/api/findings/" + f.id, { method: "PUT", json: body })); $("#modal").hidden = true; toast("Saved"); if (isNew) ST.workspace.findings++; drawEngineChip(); if ($("#p-findings").classList.contains("on")) loadFindings(); } catch (e) { toast(e.message); }
    } }, "Save")));
  $("#modal").hidden = false; F.title.focus();
}

/* ------------------------------------------------------------ knowledge */
async function loadKb() {
  const k = await api("/api/kb"); ST.kb = k; drawEngineChip();
  $("#kbStats").textContent = `${k.chunks.toLocaleString()} chunks`;
  $("#kbSources").innerHTML = ""; $("#kbSources").append(h("table", { class: "t" }, k.sources.map(s => h("tr", {}, h("td", {}, s.name), h("td", { class: "hint" }, s.chunks.toLocaleString() + " chunks")))));
  $("#kbQuarWrap").hidden = !k.quarantined; $("#kbQuar").innerHTML = "";
  k.quarantined_items.forEach(q => $("#kbQuar").append(h("div", { class: "msgline bad" }, `${q.source} › ${q.heading}: ${q.matched.join("; ")}`)));
}
async function kbUpload(files) {
  if (!files.length) return; const fd = new FormData(); [...files].forEach(f => fd.append("files", f)); fd.append("mode", $("#kbReplace").checked ? "replace" : "append");
  $("#kbMsg").className = "msgline"; $("#kbMsg").textContent = "Indexing…";
  try { const r = await api("/api/kb/upload", { method: "POST", body: fd }); $("#kbMsg").className = "msgline ok"; $("#kbMsg").textContent = `${r.documents} file(s) → ${r.chunks} chunks` + (r.quarantined ? `, ${r.quarantined} quarantined (prompt-injection patterns)` : ""); loadKb(); }
  catch (e) { $("#kbMsg").className = "msgline bad"; $("#kbMsg").textContent = e.message; }
}
function dropzone(el, input, onFiles) {
  el.addEventListener("click", () => input.click());
  ["dragenter", "dragover"].forEach(ev => el.addEventListener(ev, e => { e.preventDefault(); el.classList.add("over"); }));
  ["dragleave", "drop"].forEach(ev => el.addEventListener(ev, e => { e.preventDefault(); el.classList.remove("over"); }));
  el.addEventListener("drop", e => onFiles(e.dataTransfer.files)); input.addEventListener("change", () => { onFiles(input.files); input.value = ""; });
}

/* ----------------------------------------------------------------- models */
let LM = null;
function drawEngine() {
  const local = S.provider === "local";
  $$("#engineSeg button").forEach(b => b.classList.toggle("on", (b.dataset.engine === "local") === local));
  $("#eLocal").hidden = !local; $("#eOnline").hidden = local;
  $("#fbLocal").checked = S.fallback_local; $("#temp").value = S.temperature;
  if (!local) {
    const p = provInfo(S.provider), sel = $("#oProvider");
    sel.innerHTML = ""; ST.providers.filter(x => !x.local).forEach(x => sel.append(h("option", { value: x.id, selected: x.id === S.provider }, x.label)));
    $("#oModel").value = S.models[S.provider] || p.default_model || "";
    $("#oBaseRow").hidden = !p.custom_base; $("#oBase").value = S.base_urls[S.provider] || p.base_url;
    $("#oKeyRow").hidden = !p.needs_key; $("#oKey").value = KEYS[S.provider] || "";
    $("#oKey").placeholder = KEYS_SAVED[S.provider] ? "saved on this PC" : p.server_key ? "provided by environment" : "kept in memory for this session";
    $("#oKeySave").textContent = KEYS_SAVED[S.provider] ? "Forget saved key" : "Remember on this PC";
  }
  drawEngineChip(); drawHero();
}
async function loadLocal(quiet) {
  try { LM = await api("/api/local/status"); ST.local = LM; } catch (e) { if (!quiet) $("#lmMsg").textContent = e.message; return; }
  const rt = $("#lmRuntime"); rt.textContent = LM.runtime_available ? "runtime " + (LM.runtime_version || "ready") : "runtime missing"; rt.className = "badge " + (LM.runtime_available ? "ok" : "bad");
  $("#lmInstall").hidden = LM.runtime_available; $("#lmInstall").textContent = LM.runtime_available ? "" : LM.install_hint;
  drawEngineCard();
  if (LM.options) { $("#lmCtx").value = String(LM.options.n_ctx || 4096); $("#lmThreads").value = LM.options.n_threads || 0; $("#lmGpu").value = LM.options.n_gpu_layers || 0; }
  const ul = $("#lmList"); ul.innerHTML = "";
  if (!LM.models.length) ul.append(h("li", { class: "sub" }, `No models yet · ${LM.disk_free_h} free`));
  LM.models.forEach(m => ul.append(h("li", {}, h("div", { class: "nm" }, h("b", {}, m.name), h("div", { class: "sub" }, `${m.size_h} · ${m.source === "imported" ? "registered path" : "uploaded"}`)),
    m.active ? h("span", { class: "badge ok" }, m.loaded ? "active · loaded" : "active") : null,
    h("button", { class: "btn sm primary", "data-use": m.name, onclick: () => lmAct("/api/local/select", { name: m.name, n_ctx: +$("#lmCtx").value, n_threads: +$("#lmThreads").value || 0, n_gpu_layers: +$("#lmGpu").value || 0 }, "Loading model…") }, m.active ? "Reload" : "Use"),
    m.active ? h("button", { class: "btn sm", "data-test": m.name, onclick: testModel }, "Test") : null,
    h("button", { class: "btn sm danger", "data-del": m.name, onclick: () => confirm(`Remove ${m.name}? A registered file on disk is kept.`) && lmAct("/api/local/delete", { name: m.name }) }, "✕"))));
  drawEngineChip(); drawHero();
}
function drawEngineCard() {
  const e = LM.engine || {}, b = $("#enBadge");
  b.textContent = e.using ? (e.using === "external" ? "llama-server" : "built-in") + " · running" : LM.runtime_available ? "ready" : "none";
  b.className = "badge " + (LM.runtime_available ? "ok" : "bad");
  const lines = [`Built-in: ${e.builtin_ok ? "available" : "not usable" + (e.builtin_reason ? " (" + String(e.builtin_reason).slice(0, 160) + ")" : "")}`,
    `llama-server: ${e.server_path || "not set"}`, e.cpu].filter(Boolean);
  $("#enInfo").textContent = lines.join("\n"); $("#enInfo").style.whiteSpace = "pre-wrap";
  $("#enExt").checked = e.mode === "external";
  if (document.activeElement !== $("#enPath")) $("#enPath").value = e.server_configured || "";
}
async function engAct(path, body, busy) {
  const m = $("#enMsg"); m.className = "msgline"; m.textContent = busy;
  try { LM = await post(path, body); ST.local = LM; m.className = "msgline ok"; m.textContent = "Done. Now press Use on your model."; await loadLocal(true); }
  catch (e) { m.className = "msgline bad"; m.textContent = e.message; }
}
async function lmAct(path, body, busy) {
  const m = $("#lmMsg"); m.className = "msgline"; m.textContent = busy || "Working…";
  try { LM = await post(path, body); ST.local = LM; m.textContent = ""; if (path.endsWith("select")) { S.provider = "local"; saveSettings(); toast("Model ready"); } drawEngine(); await loadLocal(true); }
  catch (e) { m.className = "msgline bad"; m.textContent = e.message; }
}
async function testModel() {
  const o = $("#lmTestOut"); o.hidden = false; o.textContent = "Generating…";
  try { const r = await post("/api/local/test", {}); o.textContent = `${r.model} · ${fmtMs(r.ms)}\n\n${r.answer}`; } catch (e) { o.textContent = e.message; }
}
function uploadModel(files) {
  const f = files[0]; if (!f) return;
  if (!/\.gguf$/i.test(f.name)) return toast("Only .gguf files");
  const xhr = new XMLHttpRequest(), wrap = $("#lmProgWrap"), bar = $("#lmProg"), msg = $("#lmUpMsg"), t0 = Date.now();
  xhr.open("PUT", "/api/local/upload?filename=" + encodeURIComponent(f.name)); xhr.setRequestHeader("Authorization", "Bearer " + TOKEN);
  wrap.hidden = false; bar.style.width = "0"; msg.className = "msgline"; msg.textContent = "Uploading…";
  xhr.upload.onprogress = e => { if (!e.lengthComputable) return; const p = e.loaded / e.total * 100; bar.style.width = p.toFixed(1) + "%"; msg.textContent = `${p.toFixed(0)}% · ${(e.loaded / 1048576).toFixed(0)} / ${(e.total / 1048576).toFixed(0)} MB · ${(e.loaded / 1048576 / Math.max(1, (Date.now() - t0) / 1000)).toFixed(0)} MB/s`; };
  xhr.onerror = () => { msg.className = "msgline bad"; msg.textContent = "Upload failed: engine unreachable."; wrap.hidden = true; };
  xhr.onload = () => {
    let j = null; try { j = JSON.parse(xhr.responseText); } catch {}
    if (xhr.status < 300) { msg.className = "msgline ok"; msg.textContent = `Uploaded ${j.name} (${j.size_h}). Press Use to load it.`; bar.style.width = "100%"; loadLocal(true); }
    else { msg.className = "msgline bad"; msg.textContent = j && typeof j.detail === "string" ? j.detail : "Upload failed (" + xhr.status + ")"; wrap.hidden = true; }
  };
  xhr.send(f);
}

/* ------------------------------------------------------------------- init */
function bind() {
  $$(".nav").forEach(b => b.addEventListener("click", () => go(b.dataset.page)));
  $$("#modeSeg button").forEach(b => b.addEventListener("click", () => setMode(b.dataset.mode)));
  $("#engineChip").addEventListener("click", () => go("models"));
  $("#send").addEventListener("click", send);
  $("#msg").addEventListener("keydown", e => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } });
  $("#evBtn").addEventListener("click", e => { const ev = $("#evidence"); ev.hidden = !ev.hidden; e.currentTarget.classList.toggle("on", !ev.hidden); if (!ev.hidden) ev.focus(); });
  $("#toolsTog").addEventListener("click", e => { S.use_tools = !S.use_tools; e.currentTarget.classList.toggle("on", S.use_tools); saveSettings(); });
  $("#kbTog").addEventListener("click", e => { S.use_kb = !S.use_kb; e.currentTarget.classList.toggle("on", S.use_kb); saveSettings(); });
  $("#clear").addEventListener("click", () => { CHAT = []; store.set("c7chat", []); $("#evidence").value = ""; drawThread(); });
  $("#thread").addEventListener("click", e => { const b = e.target.closest(".cp"); if (b) copy(b.parentElement.querySelector("code").textContent); });
  ["wName", "wClient", "wTester", "wScope"].forEach(id => $("#" + id).addEventListener("input", saveMeta));
  $("#newFinding").addEventListener("click", () => editFinding());
  $("#modal").addEventListener("mousedown", e => { if (e.target.id === "modal") $("#modal").hidden = true; });
  document.addEventListener("keydown", e => { if (e.key === "Escape") $("#modal").hidden = true; });
  const exp = fmt => async () => { try { const r = await api("/api/report?format=" + fmt); saveFile(r.filename, r.content); } catch (e) { toast(e.message); } };
  $("#expMd").addEventListener("click", exp("md")); $("#expHtml").addEventListener("click", exp("html"));
  dropzone($("#kbDrop"), $("#kbFile"), kbUpload);
  $("#kbReset").addEventListener("click", async () => { if (confirm("Remove all documents you uploaded?")) { await post("/api/kb/reset", {}); loadKb(); } });
  dropzone($("#lmDrop"), $("#lmFile"), uploadModel);
  $("#enExt").addEventListener("change", e => engAct("/api/local/engine", { mode: e.target.checked ? "external" : "auto" }, "Switching…"));
  $("#enSet").addEventListener("click", () => engAct("/api/local/engine", { server_path: $("#enPath").value.trim(), mode: "auto" }, "Checking…"));
  $("#enInstall").addEventListener("click", () => engAct("/api/local/engine/install", { url: $("#enUrl").value.trim() || null }, "Downloading engine… this can take a minute."));
  $("#lmImport").addEventListener("click", async () => { const p = $("#lmPath").value.trim(); if (p) { await lmAct("/api/local/import", { path: p }, "Registering…"); $("#lmPath").value = ""; } });
  $$("#engineSeg button").forEach(b => b.addEventListener("click", () => { S.provider = b.dataset.engine === "local" ? "local" : (S.lastOnline || "openai"); saveSettings(); drawEngine(); }));
  $("#oProvider").addEventListener("change", e => { S.provider = S.lastOnline = e.target.value; saveSettings(); drawEngine(); });
  $("#oModel").addEventListener("input", e => { S.models[S.provider] = e.target.value; saveSettings(); drawEngineChip(); });
  $("#oBase").addEventListener("input", e => { S.base_urls[S.provider] = e.target.value; saveSettings(); });
  $("#oKey").addEventListener("input", e => { KEYS[S.provider] = e.target.value.trim(); try { sessionStorage.setItem("c7keys", JSON.stringify(KEYS)); } catch {} drawEngineChip(); });
  $("#oKeySave").addEventListener("click", async () => {
    try {
      const forget = KEYS_SAVED[S.provider];
      const r = await api("/api/settings/key", { method: "PUT", json: { provider: S.provider, key: forget ? "" : KEYS[S.provider] || "" } });
      KEYS_SAVED = r.keys_saved; if (forget) delete KEYS[S.provider];
      toast(forget ? "Key forgotten" : "Key saved on this PC"); drawEngine();
    } catch (e) { toast(e.message); }
  });
  $("#oFetch").addEventListener("click", async () => {
    const m = $("#oMsg"); m.className = "msgline"; m.textContent = "Fetching…";
    try { const r = await post("/api/models", { provider: S.provider, base_url: S.base_urls[S.provider] || null }, { key: KEYS[S.provider] }); $("#oModelList").innerHTML = ""; r.models.forEach(x => $("#oModelList").append(h("option", { value: x }))); m.className = "msgline ok"; m.textContent = `${r.models.length} models`; }
    catch (e) { m.className = "msgline bad"; m.textContent = e.message; }
  });
  $("#fbLocal").addEventListener("change", e => { S.fallback_local = e.target.checked; saveSettings(); });
  $("#temp").addEventListener("input", e => { S.temperature = Math.max(0, Math.min(1, +e.target.value || 0)); saveSettings(); });
}
async function init() {
  if (!TOKEN) { $("#gate").hidden = false; return; }
  try { ST = await api("/api/state"); const s = await api("/api/settings"); S = s.settings; KEYS_SAVED = s.keys_saved; } catch (e) { $("#gate").hidden = false; const g = $("#gate p"); if (g && !/Session/.test(e.message)) g.textContent = e.message; return; }
  if (!ST.modes[S.mode]) S.mode = "defense";
  if (S.provider !== "local") S.lastOnline = S.provider;
  bind(); drawToolList();
  $("#toolsTog").classList.toggle("on", S.use_tools); $("#kbTog").classList.toggle("on", S.use_kb);
  document.body.dataset.mode = S.mode; $$("#modeSeg button").forEach(b => b.classList.toggle("on", b.dataset.mode === S.mode));
  drawActions(); drawEngine(); drawThread(); $("#msg").focus();
}
init();
