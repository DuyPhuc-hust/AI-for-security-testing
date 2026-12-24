"use strict";
// secai web UI. All text reaches the DOM through textContent; the only innerHTML is the
// markdown renderer, which HTML-escapes its input first (reports contain untrusted code).

const MODULES = {
  recommend: { title: "Recommend policies", desc: "The AI picks the library policies that apply to this project.", needs: [], group: "Plan" },
  design: { title: "Design review", desc: "Find design flaws and check the design against the selected policies.", needs: ["design"], group: "Plan" },
  threats: { title: "Threat model", desc: "A STRIDE threat model of the design document.", needs: ["design"], group: "Plan" },
  review: { title: "Code review", desc: "Semgrep and Bandit, then AI triage, attack surface and missed logic flaws.", needs: ["source"], group: "Code" },
  pr: { title: "Pull request review", desc: "Review the patched version as a PR: comments by line, and which findings it fixes.", needs: ["source", "patched"], group: "Code" },
  test: { title: "Security tests", desc: "Generate tests for the code review findings and run them in a Docker sandbox (in-process, or over real HTTP in an isolated network).", needs: ["source", "review"], group: "Test" },
  scan: { title: "Dynamic scan", desc: "Probe the whole attack surface with bounded HTTP requests; the AI judges the real responses. Grey-box: upload source with a secai_target.yaml and secai builds it in an isolated sandbox. Black-box: give a live URL in Options (agent-only, needs you to confirm authorisation). Agent mode discovers the surface itself; the baseline scan needs a code review first.", needs: ["source"], group: "Test" },
};

const state = { settings: null, health: {}, projects: [], project: null, policies: [], facets: {}, sets: [], selected: new Set(),
                filters: {}, expanded: new Set(), openGroups: new Set(), groupsInit: false, runs: [], runId: null, tab: "policies", poll: null };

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
      h("div", { class: "row spread" }, h("button", { class: "btn", value: "cancel", formnovalidate: true }, "Cancel"),
        h("button", { class: "btn primary", value: "ok" }, submitLabel)));
    dlg.returnValue = "";   // Esc closes without setting it, so a stale "ok" from the previous dialog would submit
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

const chip = (text, kind = "") => h("span", { class: `chip ${kind}` }, h("i", { class: "dot" }), text);

async function loadHealth() {
  state.health = await api("/api/health");
  const el = document.getElementById("health");
  el.replaceChildren(
    chip(state.health.llm_configured ? "AI ready" : "AI not configured", state.health.llm_configured ? "ok" : "warn"),
    chip(state.health.docker ? "Docker ready" : "Docker missing", state.health.docker ? "ok" : "bad"),
    chip(`${state.health.provider}: ${state.health.model || "no model"}`));
}

async function loadProjects(selectId) {
  state.projects = (await api("/api/projects")).projects;
  const id = selectId ?? state.project?.id ?? state.projects[0]?.id;
  const sel = document.getElementById("project-select");
  sel.replaceChildren(...state.projects.map((p) => h("option", { value: p.id }, p.name)));
  if (!state.projects.length) sel.append(h("option", { value: "" }, "No project"));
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

const needProject = () => h("div", { class: "empty" },
  h("h2", {}, "Start with a project"),
  h("p", { class: "muted" }, "A project holds the code or design document you want reviewed. Create one, upload a design document or a zip of the source, choose the policies, then run the modules."),
  h("button", { class: "btn primary", onclick: () => document.getElementById("new-project").click() }, "New project"));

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
  const toggle = () => { open ? state.expanded.delete(p.id) : state.expanded.add(p.id); renderPolicies(); };
  const approve = p.status === "draft" ? h("button", { class: "btn small", onclick: guard(async () => { await api(`/api/policies/${p.id}/status?status=active`, { method: "POST" }); await refreshPolicies(); }) }, "Approve") : null;
  const remove = p.source !== "builtin" ? h("button", { class: "btn small ghost danger", onclick: guard(async () => { await api(`/api/policies/${p.id}`, { method: "DELETE" }); state.selected.delete(p.id); persistSelection(); await refreshPolicies(); }) }, "Delete") : null;
  return h("div", { class: "prow" },
    h("input", { type: "checkbox", checked: state.selected.has(p.id), disabled: !state.project || p.status !== "active",
      "aria-label": `select ${p.id}`,
      onchange: (e) => { e.target.checked ? state.selected.add(p.id) : state.selected.delete(p.id); persistSelection(); renderPolicies(); } }),
    h("button", { class: "main", "aria-expanded": String(open), onclick: toggle }, h("span", { class: "pid" }, p.id), h("span", { class: "ptitle" }, p.title)),
    h("div", { class: "row" }, p.status === "draft" ? badge("draft", "draft") : null, badge(p.severity, p.severity)),
    open ? h("div", { class: "pdetail" },
      h("div", {}, p.requirement),
      h("div", { class: "chips" }, badge(p.category), p.applies_to.map((a) => badge(a)), p.source !== "builtin" ? badge(p.source) : null,
        p.tags.map((t) => h("span", { class: "stat" }, `#${t}`))),
      h("div", { class: "stat" }, `References: ${p.references.join(", ") || "none"}. CWE: ${p.cwe.join(", ") || "none"}.`),
      approve || remove ? h("div", { class: "actions" }, approve, remove) : null) : null);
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
  const extra = ["applies_to", "status", "source"].filter((k) => state.filters[k]).length;
  return h("div", { class: "toolbar" }, search,
    sel("category", "Category", Object.keys(state.facets.categories || {})),
    sel("severity", "Severity", ["critical", "high", "medium", "low"]),
    h("details", { class: "filters-more", open: extra > 0 }, h("summary", { class: "btn ghost" }, extra ? `More filters (${extra})` : "More filters"),
      h("div", { class: "filters-body" },
        sel("applies_to", "Applies to", ["code", "design"]),
        sel("status", "Status", ["active", "draft"]),
        sel("source", "Source", ["builtin", "custom", "generated"]))));
}

const CATEGORY_WORDS = { ai: "AI", api: "API", sca: "SCA" };
// "access-control" -> "Access control", "ai" -> "AI": the stored ids stay as they are, only the label is changed.
const categoryLabel = (cat) => { const w = cat.replace(/-/g, " "); return CATEGORY_WORDS[w] || w.charAt(0).toUpperCase() + w.slice(1); };

const menuItem = (label, fn, disabled = false) => h("button", { disabled, onclick: (e) => { e.currentTarget.closest("details").open = false; fn(); } }, label);

async function renderPolicies() {
  const root = document.getElementById("tab-policies");
  if (!state.policies.length && !state.total) await loadPolicies();
  const shown = state.policies.filter((p) => p.status === "active" || state.filters.status === "draft" || !state.filters.status);
  const drafts = state.policies.filter((p) => p.status === "draft").length;
  const searching = Object.values(state.filters).some((v) => v);
  const presetSel = h("select", { id: "preset-select", "aria-label": "Preset" },
    state.sets.map((s) => h("option", { value: s.id }, `${s.name} (${s.policy_ids.length})`)));
  const applyPreset = (replace) => () => {
    const set = state.sets.find((s) => s.id === presetSel.value); if (!set) return;
    if (replace) state.selected.clear();
    set.policy_ids.forEach((id) => state.selected.add(id));
    persistSelection(); renderPolicies();
  };
  const byCategory = new Map();
  for (const p of shown) { if (!byCategory.has(p.category)) byCategory.set(p.category, []); byCategory.get(p.category).push(p); }
  const categories = [...byCategory.keys()].sort();
  if (!state.groupsInit && categories.length) { state.groupsInit = true; if (categories[0]) state.openGroups.add(categories[0]); }
  const group = (cat) => {
    const items = byCategory.get(cat), active = items.filter((p) => p.status === "active");
    const chosen = items.filter((p) => state.selected.has(p.id)).length;
    const box = h("input", { type: "checkbox", "aria-label": `select all in ${cat}`, disabled: !state.project || !active.length,
      checked: active.length > 0 && chosen === active.length,
      onclick: (e) => e.stopPropagation(),
      onchange: (e) => { active.forEach((p) => e.target.checked ? state.selected.add(p.id) : state.selected.delete(p.id)); persistSelection(); renderPolicies(); } });
    box.indeterminate = chosen > 0 && chosen < active.length;          // some, not all, of this category are selected
    const el = h("details", { class: "group", open: searching || state.openGroups.has(cat) },
      h("summary", {}, box, h("span", { class: "gname" }, categoryLabel(cat)), h("span", { class: "gcount" }, `${items.length}`),
        chosen ? h("span", { class: "gsel" }, badge(`${chosen} selected`, "ok")) : null),
      items.map(policyRow));
    el.addEventListener("toggle", () => { el.open ? state.openGroups.add(cat) : state.openGroups.delete(cat); });
    return el;
  };
  mount(root,
    state.project ? null : h("div", { class: "prompt" },
      h("span", {}, "Create a project to select policies and run modules."),
      h("button", { class: "btn small", onclick: () => document.getElementById("new-project").click() }, "New project")),
    h("div", { class: "card" },
      h("div", { class: "row spread" },
        h("div", {}, h("h2", {}, "Policy library"),
          h("div", { class: "muted small" }, `${state.total || 0} templates. Only the ones you select are used when you run a module.`)),
        h("div", { class: "row" },
          h("button", { class: "btn primary", disabled: !state.project, onclick: guard(recommend) }, "AI recommend"),
          h("details", { class: "menu" }, h("summary", { class: "btn" }, "More"),
            h("div", { class: "menu-pop" },
              menuItem("Add preset to selection", applyPreset(false), !state.project),
              menuItem("Save selection as set", guard(saveSet), !state.project),
              menuItem("New policy…", guard(newPolicy)),
              menuItem("Generate policies with AI…", guard(generatePolicies)))))),
      h("div", { class: "row" }, h("span", { class: "muted small" }, "Preset"), presetSel,
        h("button", { class: "btn", disabled: !state.project, onclick: applyPreset(true) }, "Use preset"))),
    drafts ? h("div", { class: "banner info" }, `${drafts} AI-generated draft(s) waiting for approval. Approve a draft to make it selectable.`) : null,
    h("div", { class: "card" }, filterControls(),
      h("div", { class: "selbar" },
        h("span", {}, h("strong", {}, `${state.selected.size} selected`), `, ${shown.length} shown`),
        h("div", { class: "row" },
          h("button", { class: "btn small ghost", disabled: !state.project, onclick: () => { shown.filter((p) => p.status === "active").forEach((p) => state.selected.add(p.id)); persistSelection(); renderPolicies(); } }, "Select shown"),
          h("button", { class: "btn small ghost", disabled: !state.project || !state.selected.size, onclick: () => { state.selected.clear(); persistSelection(); renderPolicies(); } }, "Clear selection")))),
    categories.length ? h("div", { class: "list" }, categories.map(group)) : h("p", { class: "muted" }, "No policies match these filters."));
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
  banner("Generating. This can take a minute.", "info");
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
  const fileName = h("span", { class: "file-name" }, "No file chosen");
  const fileInput = h("input", { type: "file", accept, class: "file-native",
    onchange: () => { fileName.textContent = fileInput.files[0] ? fileInput.files[0].name : "No file chosen"; } });
  const picker = h("label", { class: "file-picker" }, h("span", { class: "file-btn" }, "Choose file"), fileInput, fileName);
  const upload = guard(async () => {
    if (!fileInput.files[0]) return banner("Choose a file first.");
    const form = new FormData(); form.append("file", fileInput.files[0]);
    await api(kind === "design" ? `/api/projects/${state.project.id}/design` : `/api/projects/${state.project.id}/source?kind=${kind}`, { method: "POST", form });
    await loadProject(state.project.id); banner(`${title} uploaded.`, "info");
  });
  const text = textOption && h("textarea", { placeholder: "Paste the design document here", id: "design-text" });
  return h("div", { class: "card" },
    h("div", { class: "drop-head" }, h("h2", {}, title), has ? badge(kind === "design" ? "uploaded" : (f.source_files === 1 ? "1 source file" : `${f.source_files || "✓"} source files`), "ok") : badge(kind === "patched" ? "optional" : "missing", "req")),
    h("p", { class: "muted small" }, help),
    h("div", { class: "row" }, picker, h("button", { class: "btn accent", onclick: upload }, "Upload"),
      has ? h("button", { class: "btn ghost danger", onclick: guard(async () => { await api(`/api/projects/${state.project.id}/files/${kind}`, { method: "DELETE" }); await loadProject(state.project.id); }) }, "Remove") : null),
    text ? h("details", { class: "inline" }, h("summary", {}, "…or paste the text instead"), text,
      h("div", { class: "row" }, h("button", { class: "btn", onclick: guard(async () => {
        const form = new FormData(); form.append("text", text.value);
        await api(`/api/projects/${state.project.id}/design`, { method: "POST", form }); await loadProject(state.project.id);
      }) }, "Save pasted text"))) : null);
}

function renderInputs() {
  const root = document.getElementById("tab-inputs");
  if (!state.project) return mount(root, needProject());
  mount(root, 
    uploadCard("design", "Design document", "Architecture or design description (Markdown or text, up to 10 MB). Used by the design review and the threat model.", ".md,.txt,text/*", true),
    uploadCard("source", "Source code", "A .zip of the code base (up to 300 MB and 30,000 files by default). For security tests, include a secai_harness.py at the root (see samples/vuln_shop).", ".zip"),
    uploadCard("patched", "Patched version", "Optional. A .zip of the fixed code or pull-request version: used by the PR review, and to validate generated tests (they must fail on the source and pass here).", ".zip"));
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
  const card = (key, m) => {
    const missing = m.needs.filter((n) => !ready[n]);
    const noAI = h("input", { type: "checkbox", id: `noai-${key}` });
    const httpMode = h("select", { id: `mode-${key}` },
      h("option", { value: "inprocess" }, "In-process (Flask test client, secai_harness.py)"),
      h("option", { value: "http" }, "Real HTTP, isolated network (secai_target.yaml)"));
    const maxReq = h("input", { type: "number", min: 1, max: 2000, value: 200 });
    const scanMaxReq = h("input", { type: "number", min: 1, max: 4000, value: 400 });
    const scanMaxProbes = h("input", { type: "number", min: 1, max: 500, value: 60 });
    const scanMaxPerEntry = h("input", { type: "number", min: 1, max: 20, value: 3 });
    const scanRounds = h("select", { id: `rounds-${key}` },
      h("option", { value: "2", selected: true }, "2 (default)"),
      h("option", { value: "1" }, "1 (single pass)"));
    // Black-box: scan a live URL directly, no source upload. Entering a URL switches the scan card to agent-only
    // black-box mode; the authorisation box is then required (a live target is not the sandbox a source build gives).
    const scanUrl = h("input", { type: "url", class: "num-wide", placeholder: "https://target.example (blank: scan uploaded source)" });
    const scanAuthorize = h("input", { type: "checkbox" });
    const scanInsecure = h("input", { type: "checkbox" });
    const scanSeed = h("textarea", { rows: 3, class: "num-wide",
      placeholder: "optional login seed (YAML): a `seed:` block with login + users, and a `description:`" });
    const agentBox = h("input", { type: "checkbox" });
    // The dynamic scan runs the planner by default (service.agent_scan_planned), which spreads one budget over
    // many intents, so its agent-mode ceilings start at the planner floor (service.PLANNER_WEB_DEFAULTS); every
    // other module keeps the single-loop defaults. Leaving a box untouched sends nothing and the server applies
    // this same floor; changing it wins.
    const agentDef = key === "scan" ? { steps: 200, tokens: 1500000, mins: 60 } : { steps: 80, tokens: 600000, mins: 30 };
    const maxSteps = h("input", { type: "number", min: 1, max: 200, value: agentDef.steps });
    // Token and time ceilings for an agent run (the hard stops that guarantee it ends; see service._agent_limits).
    // Tokens is input+output summed across the whole run; minutes is wall-clock, sent to the server as seconds.
    const maxTokens = h("input", { type: "number", class: "num-wide", min: 10000, max: 5000000, step: 10000, value: agentDef.tokens });
    const agentMins = h("input", { type: "number", min: 1, max: 120, value: agentDef.mins });
    // The extra steps run on their own (service.AUTO_ADVANCED). The only choice offered is the opposite one: save tokens.
    const economy = h("input", { type: "checkbox" });
    const AUTO = {
      design: "per-domain rules for what the design mentions",
      threats: "reference threat catalog + a completeness pass for components and flows left without a threat",
      review: "a second AI call tries to disprove each finding, then a variant search looks for the same bug elsewhere in the code",
      pr: "risk-scaled review + a second look that tries to disprove each comment + known-noise filter + static rules on the added lines",
      scan: "pentest playbooks (how to test each weakness class, what counts as proof)",
    };
    const collect = () => {
      const o = {};
      if (economy.checked) o.economy = true;
      if (agentBox.checked && Number(maxSteps.value) !== agentDef.steps) o.max_steps = Number(maxSteps.value);
      if (agentBox.checked && Number(maxTokens.value) !== agentDef.tokens) o.max_agent_tokens = Number(maxTokens.value);
      if (agentBox.checked && Number(agentMins.value) !== agentDef.mins) o.agent_timeout = Number(agentMins.value) * 60;
      return o;
    };
    const busy = state.runs.some((r) => r.module === key && (r.status === "queued" || r.status === "running"));
    const status = missing.length ? badge(`needs ${missing.map((n) => n === "review" ? "a code review run" : n).join(", ")}`, "req") : latest[key] ? badge("ran before", "ok") : null;
    const scanOpts = () => {
      const o = { max_requests: Number(scanMaxReq.value) || 400, max_probes: Number(scanMaxProbes.value) || 60,
                  max_probes_per_entry: Number(scanMaxPerEntry.value) || 3, rounds: Number(scanRounds.value) || 2 };
      if (scanUrl.value.trim()) { o.url = scanUrl.value.trim(); o.authorize = scanAuthorize.checked;
        if (scanInsecure.checked) o.insecure = true;
        if (scanSeed.value.trim()) o.seed = scanSeed.value; }
      return o;
    };
    // A black-box URL scan is agent-only, so entering a URL forces agent mode on regardless of the checkbox.
    const scanAgent = () => agentBox.checked || (key === "scan" && scanUrl.value.trim().length > 0);
    const runBtn = h("button", { class: "btn accent", disabled: busy || missing.length > 0,
      onclick: guard(() => startRun(key, { ...(key === "review" ? (noAI.checked ? { no_llm: true } : {})
        : key === "test" ? { mode: httpMode.value, max_requests: Number(maxReq.value) || 200 }
        : key === "scan" ? scanOpts() : {}), ...collect() }, key === "scan" ? scanAgent() : agentBox.checked)) },
      busy ? "Running…" : "Run");
    const outer = h("div", { class: "card run-card" },
      h("div", { class: "head" }, h("h2", {}, m.title), status),
      h("p", { class: "desc" }, m.desc),
      h("details", { class: "opts" }, h("summary", {}, "Options"),
        h("div", { class: "opts-body" },
          key === "review" ? h("label", { class: "check" }, noAI, "SAST tools only (no AI, no API key needed)") : null,
          key === "test" ? h("div", { class: "fields" },
            h("label", { class: "field" }, "Mode", httpMode),
            h("label", { class: "field" }, "Max requests (http mode)", maxReq)) : null,
          key === "scan" ? h("div", { class: "fields" },
            h("label", { class: "field" }, "Rounds", scanRounds),
            h("label", { class: "field" }, "Max requests", scanMaxReq),
            h("label", { class: "field" }, "Max probes total", scanMaxProbes),
            h("label", { class: "field" }, "Probes / entry point", scanMaxPerEntry)) : null,
          key === "scan" ? h("div", { class: "blackbox" },
            h("p", { class: "note" }, "Black-box: scan a live URL instead of uploaded source (no secai_target.yaml, no sandbox). Agent-only."),
            h("label", { class: "field" }, "Live target URL", scanUrl),
            h("label", { class: "check" }, scanAuthorize, "I am authorised to security-test this live target"),
            h("label", { class: "check" }, scanInsecure, "Allow a self-signed / untrusted TLS cert (staging, internal)"),
            h("label", { class: "field" }, "Seed logins (optional)", scanSeed)) : null,
          AUTO[key] ? h("div", {},
            h("p", { class: "note" }, "Runs in advanced mode automatically: " + AUTO[key] + "."),
            h("label", { class: "check" }, economy, "Save tokens (turn the extra steps off; for a small free quota)")) : null,
          h("div", { class: "row" },
            h("label", { class: "check" }, agentBox, "Agent mode"),
            h("span", { class: "muted small" }, "max steps"), maxSteps,
            h("span", { class: "muted small" }, "max tokens"), maxTokens,
            h("span", { class: "muted small" }, "max minutes"), agentMins))),
      h("div", { class: "foot" },
        h("span", { class: "stat" }, ["design", "review", "pr", "test"].includes(key) ? `${state.selected.size} policies selected` : ""),
        runBtn));
    if (key === "scan") {
      // A URL in the box is black-box mode: source is no longer required, but the authorisation box is. Toggle the
      // Run button live (no re-render, so the fields keep focus) as the URL and the box change.
      const urlMode = () => scanUrl.value.trim().length > 0;
      const orig = status ? { t: status.textContent, c: status.className } : null;
      const sync = () => {
        runBtn.disabled = busy || (urlMode() ? !scanAuthorize.checked : missing.length > 0);
        // the source-requirement badge is wrong in black-box mode (no source needed) - reflect the mode instead
        if (status) {
          if (urlMode()) { status.textContent = "black-box (live URL)"; status.className = "badge ok"; }
          else if (orig) { status.textContent = orig.t; status.className = orig.c; }
        }
      };
      scanUrl.oninput = sync; scanAuthorize.onchange = sync; sync();
    }
    return outer;
  };
  const sections = ["Plan", "Code", "Test"].map((name) => [
    h("div", { class: "section-title" }, h("h2", {}, name),
      h("span", {}, { Plan: "design and policies", Code: "source code review", Test: "tests and live scanning" }[name])),
    h("div", { class: "grid" }, Object.entries(MODULES).filter(([, m]) => m.group === name).map(([key, m]) => card(key, m)))]);
  mount(root,
    h("div", { class: "hint" }, "Agent mode lets the AI choose what to read or request next, within step, token and request limits; it uses more tokens. Open Options on a card to change a run."),
    sections.flat());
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
      h("span", { class: "muted small" }, new Date(r.created).toLocaleString() + (r.policy_ids.length ? `, ${r.policy_ids.length} policies` : "")),
      badge(r.status, r.status === "done" ? "ok" : r.status === "error" ? "bad" : "draft"),
      h("span", {}))) : h("div", { class: "row" }, h("span", { class: "muted" }, "No runs yet."), h("button", { class: "btn small", onclick: () => setTab("run") }, "Go to Run modules")));
  const d = state.runDetail && state.runDetail.project_id === state.project.id ? state.runDetail : null;
  const detail = !d ? null : h("div", { class: "card" },
    h("div", { class: "row spread" }, h("h2", {}, `${MODULES[d.module]?.title || d.module}: ${d.status}`),
      d.status === "done" ? h("div", { class: "row" },
        ["md", "json"].concat(d.has_sarif ? ["sarif"] : [], d.module === "threats" ? ["tdmodel"] : [])
          .map((fmt) => h("a", { class: "btn", href: `/api/runs/${d.id}/download?format=${fmt}` }, fmt === "tdmodel" ? "Threat Dragon" : fmt.toUpperCase()))) : null),
    d.status === "error" ? h("div", { class: "banner" }, d.error) : null,
    d.status === "queued" || d.status === "running" ? h("p", { class: "muted" }, "Working… this page updates automatically.") : null,
    d.usage?.calls ? h("p", { class: "stat" }, `${d.usage.provider ? `${d.usage.provider}: ${d.usage.model}, ` : ""}${d.usage.calls} model calls, ${d.usage.input_tokens} in / ${d.usage.output_tokens} out tokens`) : null,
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
    result.replaceChildren(r.ok ? badge(`OK: ${r.provider}: ${r.model} (${r.detail})`, "ok") : h("div", { class: "banner" }, r.error));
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
