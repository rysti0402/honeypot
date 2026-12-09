"use strict";
// Renders data/stats.json. Every string from the data is attacker-controlled: it only ever goes in via textContent.

const NF = new Intl.NumberFormat();
const CF = new Intl.NumberFormat(undefined, { notation: "compact", maximumFractionDigits: 1 });
const $ = (id) => document.getElementById(id);
const fmt = (n) => (n == null ? "–" : NF.format(n));
const fmtTile = (n) => (n == null ? "–" : n >= 10000 ? CF.format(n) : NF.format(n));
const SVGNS = "http://www.w3.org/2000/svg";

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}
function svg(tag, attrs, parent) {
  const e = document.createElementNS(SVGNS, tag);
  for (const k in attrs) e.setAttribute(k, attrs[k]);
  if (parent) parent.appendChild(e);
  return e;
}

// ---------- tooltip (shared) ----------
const tip = $("tooltip");
function showTip(value, label, x, y) {
  tip.replaceChildren();
  const v = el("div", "tv"); v.append(el("span", "tk"), document.createTextNode(value));
  tip.append(v, el("div", "tl", label));
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  const left = Math.min(Math.max(8, x + 14), window.innerWidth - r.width - 8);
  const top = y - r.height - 12 < 8 ? y + 16 : y - r.height - 12;
  tip.style.left = left + "px"; tip.style.top = top + "px";
}
const hideTip = () => { tip.hidden = true; };

// ---------- ranked bars ----------
function bars(id, rows, { label = (k) => String(k), unit = "hits" } = {}) {
  const ol = $(id);
  ol.replaceChildren();
  if (!rows || !rows.length) { ol.append(el("li", "empty", "No data yet")); return; }
  const max = Math.max(...rows.map((r) => r[1])) || 1;
  const total = rows.reduce((s, r) => s + r[1], 0);
  for (const [k, v] of rows) {
    const name = label(k);
    const li = el("li");
    li.tabIndex = 0;
    li.setAttribute("aria-label", `${name}: ${fmt(v)} ${unit}`);
    const track = el("span", "track"), bar = el("span", "bar");
    bar.style.width = (100 * v / max).toFixed(2) + "%";
    track.append(bar);
    li.append(el("span", "name", name), track, el("span", "val", fmt(v)));
    const detail = `${name}  ·  ${(100 * v / total).toFixed(1)}% of the top ${rows.length}`;
    li.addEventListener("pointermove", (e) => showTip(`${fmt(v)} ${unit}`, detail, e.clientX, e.clientY));
    li.addEventListener("pointerleave", hideTip);
    li.addEventListener("focus", () => { const r = li.getBoundingClientRect(); showTip(`${fmt(v)} ${unit}`, detail, r.left + r.width / 2, r.top); });
    li.addEventListener("blur", hideTip);
    ol.append(li);
  }
}

// ---------- timeline (single series area) ----------
function niceStep(max, ticks) {
  const raw = max / ticks, p = Math.pow(10, Math.floor(Math.log10(raw || 1)));
  return [1, 2, 2.5, 5, 10].map((m) => m * p).find((s) => s >= raw) || p * 10;
}
const hourFmt = new Intl.DateTimeFormat(undefined, { weekday: "short", month: "short", day: "numeric", hour: "numeric" });
const dayFmt = new Intl.DateTimeFormat(undefined, { weekday: "short", day: "numeric" });

// while the honeypot is younger than the window, start at its first hour (but show at least 24 h)
function trimLeading(points) {
  if (!points) return points;
  const first = points.findIndex((p) => p[1] > 0);
  return first < 0 ? points : points.slice(Math.max(0, Math.min(first, points.length - 25)));
}

function timeline(points) {
  const box = $("timeline");
  box.replaceChildren();
  points = trimLeading(points);
  if (!points || points.length < 2) { box.append(el("p", "sub", "No data yet")); return; }
  const W = Math.max(320, box.clientWidth), H = 240, m = { t: 22, r: 12, b: 26, l: 48 };
  const iw = W - m.l - m.r, ih = H - m.t - m.b;
  const n = points.length, vmax = Math.max(1, ...points.map((p) => p[1]));
  const step = niceStep(vmax, 4), ymax = Math.ceil(vmax / step) * step;
  const x = (i) => m.l + (i / (n - 1)) * iw, y = (v) => m.t + ih - (v / ymax) * ih;
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", tabindex: "0",
    "aria-label": `Attacks per hour over the last 7 days, peak ${fmt(vmax)} per hour. Use arrow keys to read each hour.` }, box);

  for (let v = 0; v <= ymax + 1e-9; v += step) {
    svg("line", { class: v === 0 ? "baseline" : "gridline", x1: m.l, x2: W - m.r, y1: y(v), y2: y(v) }, s);
    const t = svg("text", { class: "tick", x: m.l - 8, y: y(v) + 4, "text-anchor": "end" }, s);
    t.textContent = ymax >= 10000 ? CF.format(v) : NF.format(v);
  }
  points.forEach(([ts], i) => {   // a tick at each local midnight
    const d = new Date(ts);
    if (d.getHours() === 0 && x(i) > m.l + 20 && x(i) < W - m.r - 20) {
      const t = svg("text", { class: "tick", x: x(i), y: H - 6, "text-anchor": "middle" }, s);
      t.textContent = dayFmt.format(d);
    }
  });
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)},${y(p[1]).toFixed(1)}`).join("");
  svg("path", { class: "area", d: `${line}L${x(n - 1)},${y(0)}L${x(0)},${y(0)}Z` }, s);
  svg("path", { class: "line", d: line }, s);

  // label the one extreme: the peak hour
  const pi = points.findIndex((p) => p[1] === vmax);
  const pl = svg("text", { class: "peak", x: x(pi), y: y(vmax) - 8,
    "text-anchor": x(pi) > W - 90 ? "end" : x(pi) < m.l + 60 ? "start" : "middle" }, s);
  pl.textContent = `peak ${fmt(vmax)}/h`;

  const cross = svg("line", { class: "cross", y1: m.t, y2: m.t + ih, visibility: "hidden" }, s);
  const dot = svg("circle", { class: "dot", r: 4, visibility: "hidden" }, s);
  const hit = svg("rect", { x: m.l, y: 0, width: iw, height: H, fill: "transparent" }, s);
  let cur = n - 1;
  const show = (i, cx, cy) => {
    cur = i;
    const [ts, v] = points[i];
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.setAttribute("visibility", "visible");
    dot.setAttribute("cx", x(i)); dot.setAttribute("cy", y(v)); dot.setAttribute("visibility", "visible");
    showTip(`${fmt(v)} attacks`, hourFmt.format(new Date(ts)), cx, cy);
  };
  const hide = () => { cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); hideTip(); };
  const toScreen = (i) => { const r = s.getBoundingClientRect(), k = r.width / W; return [r.left + x(i) * k, r.top + y(points[i][1]) * k]; };
  hit.addEventListener("pointermove", (e) => {
    const r = s.getBoundingClientRect(), px = (e.clientX - r.left) * (W / r.width);
    const i = Math.max(0, Math.min(n - 1, Math.round(((px - m.l) / iw) * (n - 1))));
    show(i, e.clientX, e.clientY);
  });
  hit.addEventListener("pointerleave", hide);
  s.addEventListener("focus", () => show(cur, ...toScreen(cur)));
  s.addEventListener("blur", hide);
  s.addEventListener("keydown", (e) => {
    const d = { ArrowLeft: -1, ArrowRight: 1, PageUp: -24, PageDown: 24 }[e.key];
    if (d == null) return;
    e.preventDefault();
    const i = Math.max(0, Math.min(n - 1, cur + d));
    show(i, ...toScreen(i));
  });
}

function timelineTable(points) {
  const wrap = $("timeline-table");
  wrap.replaceChildren();
  const sc = el("div", "scroll"), t = el("table"), head = el("tr");
  head.append(el("th", null, "Hour"), el("th", null, "Attacks"));
  t.append(head);
  for (const [ts, v] of (trimLeading(points) || []).slice().reverse()) {
    const tr = el("tr");
    tr.append(el("td", null, hourFmt.format(new Date(ts))), el("td", null, fmt(v)));
    t.append(tr);
  }
  sc.append(t); wrap.append(sc);
}

// ---------- page ----------
function ago(iso) {
  const min = Math.round((Date.now() - new Date(iso)) / 60000);
  if (min < 2) return "just now";
  if (min < 120) return `${min} minutes ago`;
  const h = Math.round(min / 60);
  return h < 48 ? `${h} hours ago` : `${Math.round(h / 24)} days ago`;
}

const SEVERITY = { 1: "1 · High", 2: "2 · Medium", 3: "3 · Low", 4: "4 · Info" };

function render(d) {
  const t = d.totals || {};
  $("k-attacks30").textContent = fmt(t.attacks_30d);
  $("k-attacks24").textContent = fmtTile(t.attacks_24h);
  $("k-ips").textContent = fmtTile(t.unique_ips_30d);
  $("k-countries").textContent = fmtTile(t.countries_30d);
  $("k-logins").textContent = fmtTile(t.logins_30d);
  $("k-alerts").textContent = fmtTile(t.suricata_alerts_30d);

  // while the honeypot is younger than the window, say so instead of implying 30 days of data
  const ageH = d.since ? (new Date(d.generated) - new Date(d.since)) / 3600e3 : Infinity;
  if (ageH < 30 * 24) {
    const day = new Date(d.since).toLocaleDateString(undefined, { month: "short", day: "numeric" });
    $("l-attacks30").textContent = `Attacks since ${day}`;
  }
  $("t-attacks24").hidden = ageH < 25;     // until day 2 it would just repeat the headline number
  if (t.suricata_replies_30d) {
    $("replies-note").textContent = ` Alerts on the honeypot's own replies (${fmt(t.suricata_replies_30d)}, such as` +
      " RDP and VNC server responses) are left out, so every figure here is traffic arriving at the honeypot.";
  }

  const gen = new Date(d.generated);
  $("updated").textContent = `Updated ${ago(d.generated)} (${gen.toLocaleString()})` +
    (d.since ? ` · collecting since ${new Date(d.since).toLocaleDateString()}` : "");
  const banner = $("banner");
  if (d.sample) { banner.textContent = "Sample data: the live feed has not published yet."; banner.hidden = false; }
  else if (Date.now() - gen > 3 * 3600e3) { banner.textContent = `The feed has not updated for ${ago(d.generated).replace(" ago", "")}. These are the last published numbers.`; banner.hidden = false; }

  timeline(d.hourly_7d); timelineTable(d.hourly_7d);
  bars("honeypots", d.honeypots);
  bars("ports", d.ports, { label: (p) => `port ${p}` });
  bars("countries", d.countries);
  bars("networks", d.networks);
  const s = d.suricata || {};
  bars("signatures", s.signatures, { unit: "alerts" });
  bars("cves", s.cves, { unit: "alerts" });
  bars("categories", s.categories, { unit: "alerts" });
  bars("severity", s.severity, { label: (k) => SEVERITY[k] || String(k), unit: "alerts" });
  const c = d.cowrie || {};
  bars("usernames", c.usernames, { unit: "attempts" });
  bars("passwords", c.passwords, { unit: "attempts" });
  bars("commands", c.commands, { unit: "times" });
}

// ---------- weekly notes (data/weekly.json, written by .github/scripts/weekly_notes.py) ----------
const dateFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric" });
const span = (w) => `${dateFmt.format(new Date(w.from))} – ${dateFmt.format(new Date(w.to))}`;

function noteCard(n) {
  const card = el("section", "card"), p = el("p");
  card.append(el("h2", null, n.title));
  for (const seg of n.body || []) p.append(typeof seg === "string" ? document.createTextNode(seg) : el("code", null, seg.code));
  card.append(p);
  if (n.tags && n.tags.length) card.append(el("p", "tags", n.tags.join(" · ")));
  return card;
}

function weekly(doc) {
  const weeks = (doc && doc.weeks) || [];
  if (!weeks.length) return;
  const [cur, ...older] = weeks;
  $("weekly-sub").textContent = `This week (${span(cur)}), compared with the week before. Written automatically every ` +
    "Monday from the honeypot's data; the wording comes from fixed templates, not an AI." +
    (cur.first_week ? " This is the first full week online, so there is no comparison yet." : "");
  $("weekly-notes").replaceChildren(...cur.notes.map(noteCard));
  if (older.length) {
    const box = $("weekly-archive");
    for (const w of older) {
      const d = el("details", "week");
      d.append(el("summary", null, span(w)));
      const g = el("div", "grid notes");
      g.append(...w.notes.map(noteCard));
      d.append(g);
      box.append(d);
    }
    $("weekly-older").hidden = false;
  }
  $("weekly").hidden = false;
}

fetch(`data/weekly.json?h=${Math.floor(Date.now() / 600000)}`, { cache: "no-cache" })
  .then((r) => (r.ok ? r.json() : null))
  .then(weekly)
  .catch(() => {});

let data = null;
fetch(`data/stats.json?h=${Math.floor(Date.now() / 600000)}`, { cache: "no-cache" })
  .then((r) => { if (!r.ok) throw new Error(`HTTP ${r.status}`); return r.json(); })
  .then((d) => { data = d; render(d); })
  .catch((e) => { $("updated").textContent = `Could not load the stats (${e.message}).`; });

let rt;
window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => data && timeline(data.hourly_7d), 150); });
