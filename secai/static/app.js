"use strict";
// secai web UI. All text reaches the DOM through textContent; the only innerHTML is the
// markdown renderer, which HTML-escapes its input first (reports contain untrusted code).

const MODULES = {
  recommend: { title: "Recommend policies", desc: "AI picks the library policies that apply to this project.", needs: [] },
  design: { title: "Design review", desc: "Find design flaws and check the design against the selected policies.", needs: ["design"] },
  threats: { title: "Threat model", desc: "STRIDE threat model of the design document.", needs: ["design"] },
  review: { title: "Code review", desc: "Semgrep + Bandit, then AI triage, attack surface and missed logic flaws.", needs: ["source"] },
  pr: { title: "Pull request review", desc: "Review the patched version as a PR against the source: comments by line, which findings it fixes.", needs: ["source", "patched"] },
  test: { title: "Security tests", desc: "Generate tests for the code review findings that match the selected policies and run them in a Docker sandbox: either in-process (secai_harness.py) or over real HTTP against the app in an isolated, internet-less network (secai_target.yaml).", needs: ["source", "review"] },
  scan: { title: "Dynamic scan", desc: "Probe the WHOLE attack surface (not just known findings) with plain, bounded HTTP requests sent by secai itself inside an isolated sandbox, then have AI judge the real responses into a findings report. Needs secai_target.yaml.", needs: ["source", "review"] },
};

const state = { settings: null, health: {}, projects: [], project: null, policies: [], facets: {}, sets: [], selected: new Set(),
                filters: {}, expanded: new Set(), runs: [], runId: null, tab: "policies", poll: null };

// ---------------- helpers ----------------

function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "class") el.className = v;
    // The page's CSP has no 'unsafe-inline', which blocks a style="..." attribute; setting properties through the
    // CSSOM is allowed, so a style string is applied declaration by declaration.
    else if (k === "style") for (const d of String(v).split(";")) {
      const i = d.indexOf(":");
      if (i > 0) el.style.setProperty(d.slice(0, i).trim(), d.slice(i + 1).trim());
    }
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (v === true) el.setAttribute(k, "");
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(kid));
  return el;
}
const badge = (text, cls = "") => h("span", { class: `badge ${cls}` }, text);
// replaceChildren() turns null into the text "null"; the render functions pass optional pieces as null.
function mount(root, ...kids) { root.replaceChildren(...kids.flat().filter((k) => k != null && k !== false)); }

async function api(path, { method = "GET", json, form } = {}) {
  const opts = { method, headers: { "X-SecAI": "1" } };
  if (json !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(json); }
  if (form) opts.body = form;
  const res = await fetch(path, opts);
  const body = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
  if (!res.ok) {
    const d = body?.detail;
    throw new Error(Array.isArray(d) ? d.map((x) => `${x.loc?.slice(-1)}: ${x.msg}`).join("; ") : d || res.statusText);
  }
  return body;
}

function banner(message, kind = "error") {
  const el = document.getElementById("banner");
  el.textContent = message || "";
  el.className = "banner" + (kind === "info" ? " info" : "");
  el.hidden = !message;
  if (message) setTimeout(() => { if (el.textContent === message) el.hidden = true; }, 9000);
}
const guard = (fn) => async (...args) => { try { await fn(...args); } catch (e) { banner(e.message); } };

function ask(title, fields, submitLabel = "OK") {
  return new Promise((resolve) => {
    const dlg = document.getElementById("dialog"), form = document.getElementById("dialog-form");
    form.replaceChildren(h("h2", {}, title), ...fields.map((f) => f.node),
      h("div", { class: "row spread" }, h("button", { class: "btn", value: "cancel" }, "Cancel"),
        h("button", { class: "btn primary", value: "ok" }, submitLabel)));
    dlg.onclose = () => resolve(dlg.returnValue === "ok" ? Object.fromEntries(fields.map((f) => [f.name, f.get()])) : null);
    dlg.showModal();
  });
}
function field(name, label, control, get) {
  return { name, node: h("label", { class: "field" }, label, control), get: get || (() => control.value) };
}

// ---------------- markdown (escaped) ----------------

const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
function inline(s) {
  return esc(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|[^*\w])\*([^*\s][^*]*)\*/g, "$1<em>$2</em>");
}
const cells = (row) => row.trim().replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map((c) => inline(c.replace(/\\\|/g, "|").trim()));

function renderMarkdown(md) {
  const lines = md.split("\n"), out = [];
  let i = 0, para = [];
  const flush = () => { if (para.length) out.push(`<p>${inline(para.join(" "))}</p>`); para = []; };
  while (i < lines.length) {
    const line = lines[i];
    if (line.startsWith("```")) {
      flush(); const code = []; i++;
      while (i < lines.length && !lines[i].startsWith("```")) code.push(lines[i++]);
      out.push(`<pre><code>${esc(code.join("\n"))}</code></pre>`); i++; continue;
    }
    if (line.startsWith("|") && /^\|[\s:|-]+\|?\s*$/.test(lines[i + 1] || "")) {
      flush(); const head = cells(line); i += 2; const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) rows.push(cells(lines[i++]));
      out.push('<div class="table-wrap"><table><thead><tr>' + head.map((c) => `<th>${c}</th>`).join("") + "</tr></thead><tbody>" +
        rows.map((r) => "<tr>" + r.map((c) => `<td>${c}</td>`).join("") + "</tr>").join("") + "</tbody></table></div>");
      continue;
    }
    let m;
    if ((m = line.match(/^(#{1,4})\s+(.*)/))) { flush(); out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`); }
    else if (/^[-*]\s+/.test(line)) {
      flush(); const items = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i])) items.push(lines[i++].replace(/^[-*]\s+/, ""));
      out.push("<ul>" + items.map((t) => `<li>${inline(t)}</li>`).join("") + "</ul>"); continue;
    } else if (line.startsWith(">")) { flush(); out.push(`<blockquote>${inline(line.replace(/^>\s?/, ""))}</blockquote>`); }
    else if (!line.trim()) flush();
    else para.push(line);
    i++;
  }
  flush();
  return out.join("\n");
}

// ---------------- load / project ----------------

async function loadHealth() {
  state.health = await api("/api/health");
  const el = document.getElementById("health");
  el.replaceChildren(
    badge(state.health.llm_configured ? "AI ready" : "AI not configured — see Settings", state.health.llm_configured ? "ok" : "draft"),
    badge(state.health.docker ? "Docker ready" : "Docker missing", state.health.docker ? "ok" : "bad"),
    badge(`${state.health.provider}: ${state.health.model || "no model"}`));
}

async function loadProjects(selectId) {
  state.projects = (await api("/api/projects")).projects;
  const id = selectId ?? state.project?.id ?? state.projects[0]?.id;
  const sel = document.getElementById("project-select");
  sel.replaceChildren(...state.projects.map((p) => h("option", { value: p.id }, p.name)));
  if (!state.projects.length) sel.append(h("option", { value: "" }, "— no project —"));
  if (id) sel.value = id;
  await loadProject(sel.value);
}

async function loadProject(id) {
  state.project = id ? await api(`/api/projects/${id}`) : null;
  state.selected = new Set(state.project?.selected || []);
  state.runId = null;
  document.getElementById("delete-project").disabled = !state.project;
  await loadRuns();
  renderAll();
}

async function loadPolicies() {
  const params = new URLSearchParams(Object.entries(state.filters).filter(([, v]) => v));
  const data = await api("/api/policies?" + params);
  state.policies = data.policies; state.facets = data.facets; state.total = data.total;
  state.sets = (await api("/api/policy-sets")).sets;
}

async function loadRuns() {
  state.runs = state.project ? (await api(`/api/projects/${state.project.id}/runs`)).runs : [];
  schedulePoll();
}

function schedulePoll() {
  clearTimeout(state.poll);
  if (state.runs.some((r) => r.status === "queued" || r.status === "running")) {
    state.poll = setTimeout(guard(async () => {
      await loadRuns();
      if (state.runId) await showRun(state.runId, false);
      if (state.tab === "results") renderResults(); else if (state.tab === "run") renderRun();
    }), 2000);
  }
}

function setTab(tab) {
  state.tab = tab;
  document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  for (const t of ["policies", "inputs", "run", "results", "settings"]) document.getElementById(`tab-${t}`).hidden = t !== tab;
  renderAll();
}

function renderAll() {
  ({ policies: renderPolicies, inputs: renderInputs, run: renderRun, results: renderResults, settings: renderSettings })[state.tab]();
}

const needProject = () => h("div", { class: "card muted" }, "Create or select a project first (top bar).");

// ---------------- policies tab ----------------

let saveTimer;
function persistSelection() {
  if (!state.project) return;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(guard(() => api(`/api/projects/${state.project.id}/selection`,
    { method: "PUT", json: { policy_ids: [...state.selected] } })), 300);
}

function policyRow(p) {
  const open = state.expanded.has(p.id);
  return h("div", { class: "policy" },
    h("input", { type: "checkbox", checked: state.selected.has(p.id), disabled: !state.project || p.status !== "active",
      "aria-label": `select ${p.id}`,
      onchange: (e) => { e.target.checked ? state.selected.add(p.id) : state.selected.delete(p.id); persistSelection(); renderPolicies(); } }),
    h("div", {},
      h("div", { class: "title", onclick: () => { open ? state.expanded.delete(p.id) : state.expanded.add(p.id); renderPolicies(); } }, `${p.id} · ${p.title}`),
      h("div", { class: "meta" }, badge(p.severity, p.severity), badge(p.category), p.applies_to.map((a) => badge(a)),
        p.status === "draft" ? badge("draft", "draft") : null, p.source !== "builtin" ? badge(p.source) : null,
        p.tags.map((t) => h("span", { class: "stat" }, `#${t}`)))),
    h("div", { class: "row" },
      p.status === "draft" ? h("button", { class: "btn", onclick: guard(async () => { await api(`/api/policies/${p.id}/status?status=active`, { method: "POST" }); await refreshPolicies(); }) }, "Approve") : null,
      p.source !== "builtin" ? h("button", { class: "btn ghost danger", onclick: guard(async () => { await api(`/api/policies/${p.id}`, { method: "DELETE" }); state.selected.delete(p.id); persistSelection(); await refreshPolicies(); }) }, "Delete") : null),
    open ? h("div", { class: "detail" }, p.requirement, h("div", { class: "stat" }, `References: ${p.references.join(", ") || "—"} · CWE: ${p.cwe.join(", ") || "—"}`)) : null);
}

async function refreshPolicies() { await loadPolicies(); renderPolicies(); }

function filterControls() {
  const bind = (key, el) => { el.value = state.filters[key] || ""; return el; };
  const sel = (key, label, options) => bind(key, h("select", { "aria-label": label,
    onchange: guard(async (e) => { state.filters[key] = e.target.value; await refreshPolicies(); }) },
    h("option", { value: "" }, `${label}: all`), options.map((o) => h("option", { value: o }, o))));
  const search = h("input", { type: "search", placeholder: "Search policies…", value: state.filters.q || "",
    oninput: (e) => { clearTimeout(search._t); search._t = setTimeout(guard(async () => {
      state.filters.q = e.target.value; await refreshPolicies(); document.querySelector("#tab-policies input[type=search]")?.focus(); }), 250); } });
  return h("div", { class: "row" }, search,
    sel("category", "Category", Object.keys(state.facets.categories || {})),
    sel("severity", "Severity", ["critical", "high", "medium", "low"]),
    sel("applies_to", "Applies to", ["code", "design"]),
    sel("status", "Status", ["active", "draft"]),
    sel("source", "Source", ["builtin", "custom", "generated"]));
}

async function renderPolicies() {
  const root = document.getElementById("tab-policies");
  if (!state.policies.length && !state.total) await loadPolicies();
  const shown = state.policies.filter((p) => p.status === "active" || state.filters.status === "draft" || !state.filters.status);
  const drafts = state.policies.filter((p) => p.status === "draft").length;
  const presetSel = h("select", { id: "preset-select", "aria-label": "Preset" },
    state.sets.map((s) => h("option", { value: s.id }, `${s.name} (${s.policy_ids.length})`)));
  const applyPreset = (replace) => () => {
    const set = state.sets.find((s) => s.id === presetSel.value); if (!set) return;
    if (replace) state.selected.clear();
    set.policy_ids.forEach((id) => state.selected.add(id));
    persistSelection(); renderPolicies();
  };
  mount(root, 
    h("div", { class: "card" },
      h("div", { class: "row spread" },
        h("div", {}, h("h2", {}, "Policy library"),
          h("div", { class: "muted small" }, `${state.total || 0} templates · ${state.selected.size} selected for this project. Only selected policies are used when you run a module.`)),
        h("div", { class: "row" },
          h("button", { class: "btn", onclick: guard(newPolicy) }, "New policy"),
          h("button", { class: "btn", onclick: guard(generatePolicies) }, "Generate with AI"))),
      h("div", { class: "row", style: "margin-top:10px" }, presetSel,
        h("button", { class: "btn", disabled: !state.project, onclick: applyPreset(true) }, "Use preset"),
        h("button", { class: "btn", disabled: !state.project, onclick: applyPreset(false) }, "Add preset"),
        h("button", { class: "btn", disabled: !state.project, onclick: guard(saveSet) }, "Save selection as set"),
        h("button", { class: "btn", disabled: !state.project, onclick: guard(recommend) }, "AI recommend"))),
    state.project ? null : needProject(),
    drafts ? h("div", { class: "banner info" }, `${drafts} AI-generated draft(s) waiting for approval. Approve a draft to make it selectable.`) : null,
    h("div", { class: "card" }, filterControls(),
      h("div", { class: "row spread", style: "margin:10px 0 2px" },
        h("span", { class: "stat" }, `${shown.length} shown`),
        h("div", { class: "row" },
          h("button", { class: "btn ghost", disabled: !state.project, onclick: () => { shown.filter((p) => p.status === "active").forEach((p) => state.selected.add(p.id)); persistSelection(); renderPolicies(); } }, "Select shown"),
          h("button", { class: "btn ghost", disabled: !state.project, onclick: () => { state.selected.clear(); persistSelection(); renderPolicies(); } }, "Clear selection"))),
      shown.length ? shown.map(policyRow) : h("p", { class: "muted" }, "No policies match these filters.")));
}

async function newPolicy() {
  const val = await ask("New custom policy", [
    field("title", "Title", h("input", { required: true })),
    field("requirement", "Requirement (a verifiable must / must not statement)", h("textarea", { required: true })),
    field("category", "Category", h("input", { value: "general" })),
    field("severity", "Severity", h("select", {}, ["critical", "high", "medium", "low"].map((s) => h("option", { value: s, selected: s === "medium" }, s)))),
    field("applies", "Applies to", h("select", {}, [["code", "code"], ["design", "design"], ["code,design", "code and design"]].map(([v, l]) => h("option", { value: v }, l)))),
    field("tags", "Tags (comma separated)", h("input", {})),
    field("cwe", "CWE ids (comma separated, e.g. CWE-79)", h("input", {})),
  ], "Create");
  if (!val) return;
  const list = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);
  await api("/api/policies", { method: "POST", json: { title: val.title, requirement: val.requirement, category: val.category || "general",
    severity: val.severity, applies_to: val.applies.split(","), tags: list(val.tags), cwe: list(val.cwe) } });
  await refreshPolicies();
}

async function generatePolicies() {
  const val = await ask("Generate policy templates with AI", [
    field("brief", "Describe a topic, technology stack, threat area, or paste an excerpt of a standard",
      h("textarea", { required: true, placeholder: "e.g. Flask API with JWT login, S3 file uploads and Stripe webhooks" })),
    field("count", "How many", h("input", { type: "number", min: 1, max: 40, value: 15 })),
  ], "Generate");
  if (!val) return;
  banner("Generating — this can take a minute…", "info");
  const res = await api("/api/policies/generate", { method: "POST", json: { brief: val.brief, count: Number(val.count) } });
  banner(`${res.created.length} drafts created. Review and approve the ones you want.`, "info");
  state.filters = { status: "draft" };
  await refreshPolicies();
}

async function saveSet() {
  if (!state.selected.size) return banner("Select some policies first.");
  const val = await ask("Save selection as a policy set", [field("name", "Name", h("input", { required: true }))], "Save");
  if (!val) return;
  await api("/api/policy-sets", { method: "POST", json: { name: val.name, policy_ids: [...state.selected] } });
  await refreshPolicies();
}

async function recommend() {
  await startRun("recommend");
}

// ---------------- inputs tab ----------------

function uploadCard(kind, title, help, accept, textOption) {
  const f = state.project.files, has = f[kind];
  const fileInput = h("input", { type: "file", accept });
  const upload = guard(async () => {
    if (!fileInput.files[0]) return banner("Choose a file first.");
    const form = new FormData(); form.append("file", fileInput.files[0]);
    await api(kind === "design" ? `/api/projects/${state.project.id}/design` : `/api/projects/${state.project.id}/source?kind=${kind}`, { method: "POST", form });
    await loadProject(state.project.id); banner(`${title} uploaded.`, "info");
  });
  const text = textOption && h("textarea", { placeholder: "…or paste the design document here", id: "design-text" });
  return h("div", { class: "card" },
    h("div", { class: "row spread" }, h("h2", {}, title), has ? badge(kind === "design" ? "uploaded" : `${f.source_files || "✓"} source files`, "ok") : badge("missing", "bad")),
    h("p", { class: "muted small" }, help),
    h("div", { class: "row" }, fileInput, h("button", { class: "btn primary", onclick: upload }, "Upload"),
      has ? h("button", { class: "btn ghost danger", onclick: guard(async () => { await api(`/api/projects/${state.project.id}/files/${kind}`, { method: "DELETE" }); await loadProject(state.project.id); }) }, "Remove") : null),
    text, text && h("div", { class: "row", style: "margin-top:8px" }, h("button", { class: "btn", onclick: guard(async () => {
      const form = new FormData(); form.append("text", text.value);
      await api(`/api/projects/${state.project.id}/design`, { method: "POST", form }); await loadProject(state.project.id);
    }) }, "Save pasted text")));
}

function renderInputs() {
  const root = document.getElementById("tab-inputs");
  if (!state.project) return mount(root, needProject());
  mount(root, 
    uploadCard("design", "Design document", "Architecture or design description (Markdown / text, up to 1 MB). Used by design review and threat model.", ".md,.txt,text/*", true),
    uploadCard("source", "Source code", "A .zip of the code base (max 50 MB). For security tests, include a secai_harness.py at the root (see samples/vuln_shop).", ".zip"),
    uploadCard("patched", "Patched version (optional)", "A .zip of the fixed code or pull-request version. Used by the PR review and to validate generated tests (they must fail on the source and pass here).", ".zip"));
}

// ---------------- run tab ----------------

async function startRun(module, options = {}, agent = false) {
  if (agent) options = { ...options, agent: true };
  if (!state.project) return banner("Create or select a project first.");
  const run = await api(`/api/projects/${state.project.id}/runs`, { method: "POST", json: { module, options, policy_ids: [...state.selected] } });
  state.runId = run.id;
  await loadRuns(); setTab("results"); await showRun(run.id);
}

function renderRun() {
  const root = document.getElementById("tab-run");
  if (!state.project) return mount(root, needProject());
  const f = state.project.files, latest = state.project.latest || {};
  const ready = { design: f.design, source: f.source, patched: f.patched, review: !!latest.review };
  const cards = Object.entries(MODULES).map(([key, m]) => {
    const missing = m.needs.filter((n) => !ready[n]);
    const noAI = h("input", { type: "checkbox", id: `noai-${key}` });
    const second = h("input", { type: "checkbox", id: `second-${key}` });
    const httpMode = h("select", { id: `mode-${key}` },
      h("option", { value: "inprocess" }, "In-process (Flask test client, secai_harness.py)"),
      h("option", { value: "http" }, "Real HTTP, isolated network (secai_target.yaml)"));
    const maxReq = h("input", { type: "number", min: 1, max: 2000, value: 200, style: "width:70px" });
    const scanMaxReq = h("input", { type: "number", min: 1, max: 4000, value: 400, style: "width:80px" });
    const scanMaxProbes = h("input", { type: "number", min: 1, max: 500, value: 60, style: "width:70px" });
    const scanMaxPerEntry = h("input", { type: "number", min: 1, max: 20, value: 3, style: "width:60px" });
    const scanRounds = h("select", { id: `rounds-${key}` },
      h("option", { value: "2", selected: true }, "2 (round 1 + bounded follow-up, recommended)"),
      h("option", { value: "1" }, "1 (single pass only)"));
    const agentBox = h("input", { type: "checkbox" });
    const maxSteps = h("input", { type: "number", min: 1, max: 200, value: 30, style: "width:60px" });
    // Extra options of the newer features. Only a changed control is sent, so the API sees defaults as "absent".
    const opt = {};
    const cb = (name, label) => { opt[name] = h("input", { type: "checkbox" }); return h("div", {}, h("label", { class: "small" }, opt[name], " " + label)); };
    const sel = (name, label, choices) => { opt[name] = h("select", {}, ...choices.map(([v, t]) => h("option", { value: v }, t))); return h("label", { class: "field" }, label, opt[name]); };
    const extras = {
      design: () => [cb("guides", "Add per-domain rules (web/auth, client side, AI/LLM, data isolation, cloud) for what the design mentions")],
      threats: () => [cb("catalog", "Show the model a reference threat catalog (OWASP pytm). The catalog-gap report is always produced"),
        cb("complete", "Completeness pass: one extra call for components and flows left without a threat (adds threats or says why none applies)")],
      review: () => [
        cb("verify", "Adversarial verifier: a fresh AI call tries to disprove each finding (confirmed / needs validation / rejected; one extra call each)"),
        sel("hunt", "Specialist hunters (one extra pass per attack class per file)", [["", "Off"], ["all", "All six classes"],
          ["injection,access-control", "Injection + access control"], ["crypto-and-secrets,business-logic", "Crypto/secrets + business logic"]]),
        sel("exclusions", "Drop known noise (DoS, rate limits, ReDoS, tests, docs)", [["", "Auto (on with AI)"], ["off", "Off"],
          ["default", "Default"], ["strict", "Strict (also open redirect, SSRF)"]]),
        sel("candidate_rules", "High-recall taint rules (more findings, more false alarms)", [["", "Auto (on with AI)"], ["on", "On"], ["off", "Off"]]),
        cb("no_secrets", "Skip the Gitleaks secret scan"),
        cb("incremental", "Incremental: skip what the previous review already covered on unchanged files")],
      scan: () => [
        cb("specialize", "One focused planning pass per weakness class (more AI calls, same request caps)"),
        cb("skills", "Give the planner and the judge Strix's playbooks: how to test each class, what counts as proof, what to rule out")],
      pr: () => [
        cb("tiered", "Scale the review to the change's risk (specialist reviewers for large or sensitive changes)"),
        cb("verify", "Second look: a fresh AI call tries to disprove each comment; disproved ones are dropped (one extra call each)"),
        sel("exclusions", "Drop known noise (DoS, rate limits, ReDoS, tests, docs)", [["", "Off"], ["default", "Default"], ["strict", "Strict (also open redirect, SSRF)"]])],
    };
    const extraNodes = (extras[key] || (() => []))();
    const collect = () => {
      const o = {};
      for (const [name, el] of Object.entries(opt)) {
        if (el.type === "checkbox") { if (el.checked) o[name] = true; } else if (el.value) o[name] = el.value;
      }
      if (agentBox.checked && Number(maxSteps.value) !== 30) o.max_steps = Number(maxSteps.value);
      return o;
    };
    const busy = state.runs.some((r) => r.module === key && (r.status === "queued" || r.status === "running"));
    return h("div", { class: "card" },
      h("div", { class: "row spread" }, h("h2", {}, m.title), latest[key] ? badge("ran before", "ok") : null),
      h("p", { class: "muted small" }, m.desc),
      missing.length ? h("p", { class: "small" }, badge(`needs: ${missing.map((n) => n === "review" ? "a code review run" : n).join(", ")}`, "bad")) : null,
      key === "review" ? h("div", {}, h("label", { class: "small" }, noAI, " SAST tools only (no AI, no API key needed)"),
        h("br"), h("label", { class: "small" }, second, " Second sceptical pass (fewer false alarms, more tokens)")) : null,
      key === "test" ? h("div", { class: "small" },
        h("label", { class: "field" }, "Mode", httpMode),
        h("label", { class: "field" }, "Max requests (http mode)", maxReq)) : null,
      key === "scan" ? h("div", { class: "row" },
        h("label", { class: "field" }, "Rounds", scanRounds),
        h("label", { class: "field" }, "Max requests", scanMaxReq),
        h("label", { class: "field" }, "Max probes total", scanMaxProbes),
        h("label", { class: "field" }, "Max probes / entry point", scanMaxPerEntry)) : null,
      ...extraNodes,
      h("label", { class: "small" }, agentBox,
        " Agent mode (the AI chooses what to read or request next, within step/token/request limits; uses more tokens)",
        h("span", { class: "muted" }, "  max steps "), maxSteps),
      h("div", { class: "row spread" },
        h("span", { class: "stat" }, ["design", "review", "pr", "test"].includes(key) ? `${state.selected.size} policies selected` : ""),
        h("button", { class: "btn primary", disabled: busy || missing.length > 0, onclick: guard(() => startRun(key, { ...(key === "review" ? (noAI.checked ? { no_llm: true } : { second_pass: second.checked })
          : key === "test" ? { mode: httpMode.value, max_requests: Number(maxReq.value) || 200 }
          : key === "scan" ? { max_requests: Number(scanMaxReq.value) || 400, max_probes: Number(scanMaxProbes.value) || 60,
                               max_probes_per_entry: Number(scanMaxPerEntry.value) || 3,
                               rounds: Number(scanRounds.value) || 2 } : {}), ...collect() }, agentBox.checked)) }, busy ? "Running…" : "Run")));
  });
  mount(root, h("div", { class: "grid" }, cards));
}

// ---------------- results tab ----------------

async function showRun(id, switchTab = true) {
  state.runId = id;
  state.runDetail = await api(`/api/runs/${id}`);
  if (switchTab) renderResults();
  else if (state.tab === "results") renderResults();
}

function renderResults() {
  const root = document.getElementById("tab-results");
  if (!state.project) return mount(root, needProject());
  const list = h("div", { class: "card" }, h("h2", {}, "Runs"),
    state.runs.length ? state.runs.map((r) => h("div", { class: "run-row" + (r.id === state.runId ? " sel" : ""), onclick: guard(() => showRun(r.id)) },
      h("strong", {}, MODULES[r.module]?.title || r.module),
      h("span", { class: "muted small" }, new Date(r.created).toLocaleString() + (r.policy_ids.length ? ` · ${r.policy_ids.length} policies` : "")),
      badge(r.status, r.status === "done" ? "ok" : r.status === "error" ? "bad" : "draft"),
      h("span", {}))) : h("p", { class: "muted" }, "No runs yet — start one on the Run tab."));
  const d = state.runDetail && state.runDetail.project_id === state.project.id ? state.runDetail : null;
  const detail = !d ? null : h("div", { class: "card" },
    h("div", { class: "row spread" }, h("h2", {}, `${MODULES[d.module]?.title || d.module} — ${d.status}`),
      d.status === "done" ? h("div", { class: "row" },
        ["md", "json"].concat(d.has_sarif ? ["sarif"] : [], d.module === "threats" ? ["tdmodel"] : [])
          .map((fmt) => h("a", { class: "btn", href: `/api/runs/${d.id}/download?format=${fmt}` }, fmt === "tdmodel" ? "Threat Dragon" : fmt.toUpperCase()))) : null),
    d.status === "error" ? h("div", { class: "banner" }, d.error) : null,
    d.status === "queued" || d.status === "running" ? h("p", { class: "muted" }, "Working… this page updates automatically.") : null,
    d.usage?.calls ? h("p", { class: "stat" }, `${d.usage.provider ? `${d.usage.provider}: ${d.usage.model} · ` : ""}${d.usage.calls} model calls · ${d.usage.input_tokens} in / ${d.usage.output_tokens} out tokens`) : null,
    d.module === "recommend" && d.status === "done" ? h("div", { class: "row" }, h("button", { class: "btn primary", onclick: guard(async () => {
      d.data.selected.forEach((s) => state.selected.add(s.policy_id)); persistSelection(); banner(`${d.data.selected.length} recommended policies added to the selection.`, "info"); setTab("policies");
    }) }, "Add recommended to selection")) : null,
    d.markdown ? (() => { const div = h("div", { class: "report" }); div.innerHTML = renderMarkdown(d.markdown); return div; })() : null);
  mount(root, list, detail);
}

// ---------------- settings tab ----------------

const OLLAMA_URL = "http://localhost:11434/v1";
const GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/openai";

async function renderSettings() {
  const root = document.getElementById("tab-settings");
  state.settings = await api("/api/settings");
  const s = state.settings;
  const prov = h("select", { id: "set-provider" },
    Object.entries(s.providers).map(([k, v]) => h("option", { value: k, selected: k === s.provider }, v.label)));
  const model = h("input", { id: "set-model", value: s.model || "", autocomplete: "off",
    placeholder: s.providers[s.provider].default_model || "model name, e.g. llama3.1 for Ollama" });
  const custom = s.providers[s.provider].custom_endpoint;
  const url = h("input", { id: "set-url", value: s.base_url || "", autocomplete: "off", placeholder: "leave empty for the provider's own endpoint" });
  const effort = h("select", { id: "set-effort" }, ["low", "medium", "high", "xhigh", "max"].map((e) => h("option", { value: e, selected: e === s.effort }, e)));
  const keyHint = { env: `Using the ${s.providers[s.provider].env_key} environment variable. Leave blank to keep it.`,
    session: `Session key saved (${s.key_hint}). Leave blank to keep it.`,
    none: custom ? "No key needed for most local servers. Paste one for a hosted service." : "Paste your API key" }[s.key_source];
  const key = h("input", { id: "set-key", type: "password", autocomplete: "off", spellcheck: "false", placeholder: keyHint });
  const result = h("div", { id: "set-result", class: "small", style: "margin-top:10px" });

  // Changing the provider reloads the form so the right fields (endpoint, effort) are shown.
  prov.addEventListener("change", guard(async () => {
    await api("/api/settings", { method: "PUT", json: { provider: prov.value } });
    await loadHealth(); renderSettings();
  }));

  const save = guard(async () => {
    const body = { model: model.value, effort: effort.value };
    if (custom) body.base_url = url.value;
    if (key.value) body.api_key = key.value;
    await api("/api/settings", { method: "PUT", json: body });
    key.value = "";  // the key now lives only on the server
    await loadHealth(); banner("Settings saved.", "info"); renderSettings();
  });
  const test = guard(async () => {
    result.replaceChildren(h("span", { class: "muted" }, "Testing…"));
    const r = await api("/api/settings/test", { method: "POST" });
    result.replaceChildren(r.ok ? badge(`OK — ${r.provider}: ${r.model} (${r.detail})`, "ok") : h("div", { class: "banner" }, r.error));
  });

  mount(root, 
    h("div", { class: "card" },
      h("h2", {}, "LLM provider"),
      h("p", { class: "muted small" }, "Choose which model the modules call. The key is write-only: it is kept in the server's memory, never shown again and never written to disk. Restarting the app forgets it; set the environment variable to make it permanent."),
      h("label", { class: "field" }, "Provider", prov),
      h("label", { class: "field" }, "Model", model),
      custom ? h("label", { class: "field" }, "Base URL (OpenAI-compatible endpoint)", url,
        h("div", { class: "row", style: "margin-top:6px" },
          h("button", { class: "btn", style: "width:auto", onclick: (e) => { e.preventDefault(); url.value = OLLAMA_URL; } }, "Use Ollama on this machine"),
          h("button", { class: "btn", style: "width:auto", onclick: (e) => { e.preventDefault(); url.value = GEMINI_URL;
            if (!model.value) model.placeholder = "a Gemini model id, e.g. gemini-3.8-flash"; } }, "Use Google Gemini (needs a Gemini API key below)"))) : null,
      !custom ? h("label", { class: "field" }, "Effort", effort) : null,
      h("label", { class: "field" }, "API key", key),
      h("div", { class: "row" },
        h("button", { class: "btn primary", onclick: save }, "Save"),
        h("button", { class: "btn", onclick: test }, "Test connection"),
        s.key_source === "session" ? h("button", { class: "btn ghost danger", onclick: guard(async () => {
          await api("/api/settings", { method: "PUT", json: { clear_key: true } }); renderSettings(); loadHealth(); }) }, "Forget session key") : null),
      result),
    h("div", { class: "card" }, h("h2", {}, "What leaves this machine"),
      h("p", { class: "small" }, s.provider === "anthropic" || (s.base_url && !/^https?:\/\/(localhost|127\.|\[::1\]|192\.168\.|10\.)/.test(s.base_url)) || (s.provider === "openai" && !s.base_url)
        ? "With this provider your design documents and source code are sent to a third-party service. Only use it for material you are allowed to share, and check the provider's data-retention terms."
        : "This endpoint is on your own network, so documents and code stay with your own server. Smaller local models are usually less accurate - measure before trusting the results."),
      h("p", { class: "muted small" }, "Changing the provider or endpoint discards a saved key unless you enter a new one in the same save, and a key from the environment is never sent to a custom endpoint.")));
}

// ---------------- init ----------------

document.getElementById("tabs").addEventListener("click", (e) => { if (e.target.dataset.tab) setTab(e.target.dataset.tab); });
document.getElementById("project-select").addEventListener("change", guard((e) => loadProject(e.target.value)));
document.getElementById("new-project").addEventListener("click", guard(async () => {
  const val = await ask("New project", [field("name", "Project name", h("input", { required: true, maxlength: 100 }))], "Create");
  if (!val) return;
  const form = new FormData(); form.append("name", val.name);
  const p = await api("/api/projects", { method: "POST", form });
  await loadProjects(p.id); setTab("inputs");
}));
document.getElementById("delete-project").addEventListener("click", guard(async () => {
  if (!state.project || !confirm(`Delete project "${state.project.name}" and all its runs?`)) return;
  await api(`/api/projects/${state.project.id}`, { method: "DELETE" });
  state.project = null; await loadProjects();
}));

guard(async () => { await loadHealth(); await loadPolicies(); await loadProjects(); setTab("policies"); })();
