"use strict";

// Il contenuto del traffico è controllato da terzi: va inserito SOLO come testo, mai come HTML.

const $ = (id) => document.getElementById(id);
const PAGE = 50;
const SCOPES = [
  { id: "host", name: "Sistema", note: "Tutti i processi dell'host (browser, tool, docker daemon)." },
  { id: "docker", name: "Docker", note: "Container sulle bridge Docker. Senza la CA nel container l'HTTPS funziona, ma senza cache." },
  { id: "explicit", name: "Proxy esplicito", note: "Solo i tool configurati con questo proxy (curl -x, HTTP_PROXY)." },
];
const SCOPE_NAMES = { host: "Sistema", docker: "Docker", explicit: "Esplicito", import: "Importata" };
const STATE_UI = {
  running: { cls: "pill-running", icon: "●", label: "Attivo · cache attiva" },
  stopped: { cls: "pill-paused", icon: "‖", label: "In pausa · inoltra senza cache" },
  off: { cls: "pill-off", icon: "○", label: "Spento · non intercettato" },
};
const LEARN_UI = {
  learned: ["badge-learned", "●", "Appreso: ignorato nel confronto"],
  candidate: ["badge-candidate", "◐", "In osservazione"],
  relevant: ["badge-blocked", "▲", "Rilevante: cambia la risposta"],
  blocked_vary: ["badge-blocked", "▲", "Bloccato: il server lo dichiara in Vary"],
  blocked_user: ["badge-blocked", "■", "Bloccato da te"],
  never: ["badge-neutral", "○", "Mai appreso (lista never_learn)"],
};
const state = { offset: 0, total: 0, status: null, busy: false, tab: "cache", detailId: null };

const nf = new Intl.NumberFormat("it-IT");
const nfCompact = new Intl.NumberFormat("it-IT", { notation: "compact", maximumFractionDigits: 1 });
const fmtNum = (n) => (n >= 10000 ? nfCompact.format(n) : nf.format(n));
function fmtBytes(n) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(n >= 100 ? 0 : 1)) + " " + units[i];
}
const fmtTime = (ts) => (ts ? new Date(ts * 1000).toLocaleString("it-IT") : "–");
const rate = (c) => (c && c.total ? (c.saved / c.total) * 100 : null);
const fmtRate = (r) => (r === null ? "–" : r.toFixed(r >= 10 ? 0 : 1) + "%");

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "on") for (const [ev, fn] of Object.entries(v)) node.addEventListener(ev, fn);
    else node.setAttribute(k, v);
  }
  for (const c of children) node.append(c);
  return node;
}

async function api(path, method = "GET", body = undefined) {
  const opts = { method, headers: {} };
  if (method === "POST") opts.headers["X-ProxyRecon"] = "1";
  if (body instanceof FormData) opts.body = body;
  else if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers["Content-Type"] = "application/json"; }
  let res;
  try { res = await fetch(path, opts); } catch (e) { return { error: "Pannello non raggiungibile", offline: true }; }
  const data = await res.json().catch(() => ({}));
  if (!res.ok && !data.error) data.error = `HTTP ${res.status}`;
  return data;
}

// ---- filtri condivisi (statistiche, elenco, export, svuota) ----

function filterValues() {
  const f = {
    scope: $("f-scope").value, proto: $("f-proto").value, q: $("f-q").value.trim(),
    method: $("f-method").value, host: $("f-host").value.trim(), status: $("f-status").value,
    hit: $("f-hit").checked ? "1" : "",
  };
  return Object.fromEntries(Object.entries(f).filter(([, v]) => v));
}
const qs = (obj) => new URLSearchParams(obj).toString();

// ---- scope e motore ----

function renderScopes(s, perScope) {
  const cards = SCOPES.map((sc) => {
    const info = s.scopes[sc.id];
    const ui = STATE_UI[info.state];
    const unavailable = sc.id !== "explicit" && !s.transparent_available;
    const buttons = [["start", "running", "Start"], ["stop", "stopped", "Stop"], ["off", "off", "Off"]].map(([action, st, label]) =>
      el("button", {
        type: "button", "aria-pressed": String(info.state === st), text: label,
        ...(state.busy || info.state === st || (unavailable && st !== "off") ? { disabled: "" } : {}),
        on: { click: () => scopeAction(sc.id, action) },
      }));
    const c = perScope[sc.id] || null;
    const stats = el("div", { class: "scope-stats" },
      el("span", {}, "Risparmiate ", el("b", { text: c ? fmtNum(c.saved) : "0" })),
      el("span", {}, "Inoltrate ", el("b", { text: c ? fmtNum(c.forwarded) : "0" })),
      el("span", {}, "Hit rate ", el("b", { text: fmtRate(rate(c)) })));
    let note = sc.note;
    if (unavailable) note = "Richiede il servizio avviato come root (scripts/install.sh).";
    else if (info.redirect === false && info.state !== "off") note = "Attenzione: redirect di sistema non attivo.";
    return el("div", { class: "scope" },
      el("div", { class: "scope-head" },
        el("div", {}, el("div", { class: "scope-title", text: sc.name }), el("div", { class: "scope-detail", text: info.detail })),
        el("span", { class: "pill " + ui.cls }, el("span", { class: "pill-icon", "aria-hidden": "true", text: ui.icon }), el("span", { text: ui.label }))),
      el("div", { class: "segmented", role: "group", "aria-label": `Stato ${sc.name}` }, ...buttons),
      stats,
      el("p", { class: "scope-note", text: note }));
  });
  $("scopes").replaceChildren(...cards);
}

function renderStatus(s) {
  state.status = s;
  const pill = $("engine-pill");
  const on = s.engine.running;
  pill.className = "pill " + (on ? "pill-running" : "pill-off");
  pill.querySelector(".pill-icon").textContent = on ? "●" : "○";
  pill.querySelector(".pill-text").textContent = on ? "Motore attivo" : "Motore spento";
  $("poweroff").disabled = state.busy || (!on && Object.values(s.scopes).every((x) => x.state === "off"));

  const parts = [];
  if (on && s.engine.started_at) parts.push(`motore avviato ${fmtTime(s.engine.started_at)}`);
  parts.push(`DNS ${s.dns ? "intercettato in Sistema e Docker" : "non intercettato"}`);
  parts.push(`apprendimento ${s.learning ? "attivo" : "disattivato"}`);
  parts.push(s.target.include ? `target: ${s.target.include} pattern inclusi` : "target: tutti gli host");
  if (s.target.exclude) parts.push(`${s.target.exclude} esclusi`);
  parts.push(`CA: ${s.ca_cert}`);
  $("info-line").textContent = parts.join(" · ");

  $("error-box").hidden = !s.last_error;
  $("error-text").textContent = s.last_error || "";
  $("warn-box").hidden = !(s.warnings && s.warnings.length);
  $("warn-text").textContent = (s.warnings || []).join("\n");
}

async function busyCall(path) {
  if (state.busy) return;
  state.busy = true;
  if (state.status) renderScopes(state.status, lastPerScope);
  try {
    const res = await api(path, "POST");
    if (res.status) renderStatus(res.status);
    if (res.error && res.status && !res.status.last_error) alert(res.error);
  } finally {
    state.busy = false;
    await refresh();
  }
}
const scopeAction = (scope, action) => busyCall(`/api/scope/${scope}/${action}`);

// ---- statistiche ----

let lastPerScope = {};
async function refreshStats() {
  const f = filterValues();
  const s = await api("/api/stats?" + qs({ scope: f.scope || "", proto: f.proto || "" }));
  if (s.error) return;
  // Le card degli scope ignorano il filtro di scope (ognuna mostra il proprio), non quello di protocollo.
  const cards = f.scope ? await api("/api/stats?" + qs({ proto: f.proto || "" })) : s;
  lastPerScope = cards.per_scope || {};
  $("k-total").textContent = fmtNum(s.total);
  $("k-saved").textContent = fmtNum(s.saved);
  $("k-saved-sub").textContent = `${fmtNum(s.hit)} identiche · ${fmtNum(s.learned_hit)} da apprendimento`;
  $("k-fwd").textContent = fmtNum(s.forwarded);
  $("k-fwd-sub").textContent = `${fmtNum(s.miss)} nuove · ${fmtNum(s.bypass)} senza cache`;
  const r = rate(s);
  $("k-rate").textContent = fmtRate(r);
  $("k-meter-fill").style.width = (r || 0) + "%";
  $("k-meter").setAttribute("aria-valuenow", (r || 0).toFixed(0));
  $("k-stored").textContent = fmtNum(s.stored);
  $("k-stored-sub").textContent = `risposte uniche · ${fmtBytes(s.stored_bytes)}`;
  $("k-bytes").textContent = fmtBytes(s.bytes_saved);
}

// ---- elenco ----

async function refreshEntries() {
  const data = await api("/api/entries?" + qs({ ...filterValues(), offset: state.offset, limit: PAGE }));
  if (data.error) return;
  state.total = data.total;
  const rows = data.items.map((it) => {
    const tr = el("tr", { tabindex: "0" },
      el("td", { class: "num", text: it.id }),
      el("td", { text: SCOPE_NAMES[it.scope] || it.scope }),
      el("td", { class: "method", text: it.method }),
      el("td", { class: "url", text: it.url + (it.host.includes("@") ? `  → ${it.host.split("@")[1]}` : "") }),
      el("td", { class: "num", text: it.proto === "dns" ? it.reason : it.status_code }),
      el("td", { class: "num", text: fmtBytes(it.resp_size) }),
      el("td", { class: "num", text: nf.format(it.hits) }),
      el("td", { text: fmtTime(it.created_at) }),
      el("td", { text: fmtTime(it.last_hit_at) }));
    tr.addEventListener("click", () => openDetail(it.id));
    tr.addEventListener("keydown", (ev) => { if (ev.key === "Enter") openDetail(it.id); });
    return tr;
  });
  $("rows").replaceChildren(...rows);
  $("empty").hidden = data.total > 0;
  const from = data.total ? state.offset + 1 : 0;
  const to = Math.min(state.offset + PAGE, data.total);
  $("page-info").textContent = `${nf.format(from)}–${nf.format(to)} di ${nf.format(data.total)}`;
  $("prev").disabled = state.offset === 0;
  $("next").disabled = state.offset + PAGE >= data.total;
  $("clear").textContent = data.total ? `Svuota (${nf.format(data.total)})` : "Svuota";
  $("clear").disabled = data.total === 0;
}

async function refreshHosts() {
  const { host, ...f } = filterValues();
  const list = await api("/api/hosts?" + qs(f));
  if (!Array.isArray(list)) return;
  $("hosts").replaceChildren(...list.map((h) => el("option", { value: h.host, label: `${h.host} (${h.n})` })));
}

async function clearEntries() {
  const f = filterValues();
  const filtered = Object.keys(f).length > 0;
  const msg = filtered
    ? `Eliminare dalla cache le ${nf.format(state.total)} voci che corrispondono ai filtri?`
    : `Eliminare TUTTA la cache (${nf.format(state.total)} voci)?`;
  if (!confirm(msg)) return;
  await api("/api/entries/clear", "POST", f);
  state.offset = 0;
  await refresh();
}

function exportHar() {
  window.location.href = "/api/export.har?" + qs(filterValues());
}

async function importHar(file) {
  const fd = new FormData();
  fd.append("file", file);
  const res = await api("/api/import", "POST", fd);
  alert(res.error ? `Import fallito: ${res.error}` : `Importate ${res.imported} richieste (${res.skipped} saltate: già presenti o senza risposta).`);
  await refresh();
}

// ---- apprendimento ----

async function refreshLearning() {
  const data = await api("/api/learning");
  if (data.error) return;
  $("learn-intro").textContent = data.enabled
    ? `Se la stessa risorsa viene richiesta con header diversi e la risposta resta identica, quell'header è un indizio di irrilevanza per l'host. ` +
      `Dopo ${data.min_samples} risposte uguali su almeno ${data.min_paths} percorsi diversi, e nessuna differenza, l'header viene ignorato nel confronto (le risposte servite così contano come "da apprendimento"). ` +
      `Allo User-Agent bastano ${data.min_samples} risposte con lo stesso testo, anche sulla stessa risorsa, ad almeno un minuto l'una dall'altra. Un 401 o 403 non viene mai dedotto.`
    : "Apprendimento disattivato nel config ([learning] enabled = false).";
  const rows = data.rules.map((r) => {
    const [cls, icon, label] = LEARN_UI[r.status] || LEARN_UI.candidate;
    const blocked = r.status === "blocked_user";
    const action = r.status === "never" || r.status === "blocked_vary" ? el("span") :
      el("button", {
        class: "btn btn-ghost btn-sm", type: "button", text: blocked ? "Sblocca" : "Blocca",
        on: { click: async () => { await api("/api/learning/block", "POST", { host: r.host, header: r.header, blocked: !blocked }); refreshLearning(); } },
      });
    return el("tr", {},
      el("td", { class: "url", text: r.host }),
      el("td", { class: "method", text: r.header }),
      el("td", { class: "num", text: nf.format(r.same) }),
      el("td", { class: "num", text: nf.format(Math.max(0, r.diff)) }),
      el("td", { class: "num", text: nf.format(r.paths) }),
      el("td", {}, el("span", { class: "badge " + cls }, el("span", { class: "pill-icon", "aria-hidden": "true", text: icon }), el("span", { text: label }))),
      el("td", {}, action));
  });
  $("learn-rows").replaceChildren(...rows);
  $("learn-empty").hidden = data.rules.length > 0;
}

// ---- programmi che non accettano la CA ----

async function refreshTls() {
  const programs = await api("/api/tls");
  if (programs.error) return;
  $("tls-rows").replaceChildren(...programs.map((p) => {
    // Chi ha accettato la CA altrove la rifiuta solo per questi host; gli altri passano sempre.
    const hosts = p.ok ? `solo ${p.hosts.slice(0, 5).join(", ")}${p.hosts.length > 5 ? ` e altri ${p.hosts.length - 5}` : ""}` : "tutti";
    return el("tr", {},
      el("td", { class: "url", text: p.name }),
      el("td", { class: "url", text: hosts }),
      el("td", { class: "num", text: nf.format(p.passed) }),
      el("td", { text: fmtTime(p.last_at) }),
      el("td", {}, el("button", {
        class: "btn btn-ghost btn-sm", type: "button", text: "Riprova",
        on: { click: async () => { await api("/api/tls/forget", "POST", { ident: p.ident, fp: p.fp }); refreshTls(); } },
      })));
  }));
  $("tls-empty").hidden = programs.length > 0;
}

// ---- dettaglio ----

function renderHeaders(tableId, headers) {
  $(tableId).replaceChildren(...headers.map(([k, v]) => el("tr", {}, el("td", { text: k }), el("td", { text: v }))));
}

function renderBody(prefix, body) {
  const meta = [];
  if (body.size === 0) meta.push("Body vuoto");
  else {
    meta.push(fmtBytes(body.size) + (body.encoding ? ` (${body.encoding}, ${fmtBytes(body.decoded_size)} decompressi)` : ""));
    if (body.content_type) meta.push(body.content_type);
    if (body.kind === "binary") meta.push("binario: anteprima esadecimale");
    if (body.truncated) meta.push("troncato");
    if (body.decode_error) meta.push(body.decode_error);
  }
  $(prefix + "-body-meta").textContent = meta.join(" · ");
  let text = body.text || "";
  if (body.kind === "text" && /json/i.test(body.content_type || "") && !body.truncated) {
    try { text = JSON.stringify(JSON.parse(text), null, 2); } catch (e) { /* non è JSON valido */ }
  }
  $(prefix + "-body").textContent = text;
  $(prefix + "-body").hidden = body.size === 0;
}

async function openDetail(id) {
  const d = await api(`/api/entries/${id}`);
  if (d.error) return;
  state.detailId = id;
  $("d-title").textContent = `#${d.id} ${d.request.method} ${d.request.url}`;
  const meta = [`${SCOPE_NAMES[d.scope] || d.scope}`, `salvata ${fmtTime(d.created_at)}`,
    `servita dalla cache ${nf.format(d.hits)} volte`, `ultimo hit ${fmtTime(d.last_hit_at)}`];
  if (d.proto === "dns" && d.ttl !== null) meta.push(`TTL ${d.ttl}s`);
  $("d-meta").textContent = meta.join(" · ");
  $("d-req-line").textContent = `${d.request.method} ${d.request.url} ${d.request.http_version}`;
  renderHeaders("d-req-headers", d.request.headers);
  renderBody("d-req", d.request.body);
  $("d-resp-line").textContent = `${d.response.http_version} ${d.response.status_code} ${d.response.reason}`;
  renderHeaders("d-resp-headers", d.response.headers.concat(d.response.trailers.map(([k, v]) => [k + " (trailer)", v])));
  renderBody("d-resp", d.response.body);
  $("drawer").hidden = false;
  $("d-close").focus();
}

async function deleteDetail() {
  if (state.detailId === null || !confirm("Eliminare questa voce dalla cache?")) return;
  await api(`/api/entries/${state.detailId}/delete`, "POST");
  $("drawer").hidden = true;
  state.detailId = null;
  await refresh();
}

// ---- eventi e polling ----

async function refresh() {
  const s = await api("/api/status");
  if (s.offline) {
    $("engine-pill").className = "pill pill-off";
    $("engine-pill").querySelector(".pill-icon").textContent = "○";
    $("engine-pill").querySelector(".pill-text").textContent = "Pannello non raggiungibile: dati non aggiornati";
    return;
  }
  if (!s.error) renderStatus(s);
  await refreshStats();
  if (state.status && !state.busy) renderScopes(state.status, lastPerScope);
  if (state.tab === "cache" && state.offset === 0) await refreshEntries();
  if (state.tab === "learning") await refreshLearning();
  if (state.tab === "tls") await refreshTls();
}

function filtersChanged() { state.offset = 0; refreshStats(); refreshEntries(); refreshHosts(); }

$("poweroff").addEventListener("click", () => {
  if (confirm("Spegnere tutti gli scope e il motore? Il traffico tornerà diretto e nulla verrà più messo in cache.")) busyCall("/api/poweroff");
});
for (const id of ["f-scope", "f-proto", "f-method", "f-status", "f-hit"]) $(id).addEventListener("change", filtersChanged);
let typingTimer;
for (const id of ["f-q", "f-host"]) {
  $(id).addEventListener("input", () => { clearTimeout(typingTimer); typingTimer = setTimeout(filtersChanged, 250); });
}
$("prev").addEventListener("click", () => { state.offset = Math.max(0, state.offset - PAGE); refreshEntries(); });
$("next").addEventListener("click", () => { state.offset += PAGE; refreshEntries(); });
$("clear").addEventListener("click", clearEntries);
$("export").addEventListener("click", exportHar);
$("import").addEventListener("click", () => $("import-file").click());
$("import-file").addEventListener("change", (ev) => { if (ev.target.files[0]) importHar(ev.target.files[0]); ev.target.value = ""; });
$("d-close").addEventListener("click", () => { $("drawer").hidden = true; });
$("d-delete").addEventListener("click", deleteDetail);
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") $("drawer").hidden = true; });
for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => {
    state.tab = tab.dataset.tab;
    for (const t of document.querySelectorAll(".tab")) {
      t.classList.toggle("active", t === tab);
      t.setAttribute("aria-selected", String(t === tab));
    }
    $("tab-cache").hidden = state.tab !== "cache";
    $("tab-learning").hidden = state.tab !== "learning";
    $("tab-tls").hidden = state.tab !== "tls";
    refresh();
  });
}

refresh().then(refreshEntries).then(refreshHosts);
setInterval(refresh, 2000);
setInterval(refreshHosts, 15000);
