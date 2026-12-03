/* VulnFix-Arena site: renders site/data/*.json (written by `make report`) into hand-built SVG.
   No libraries. All data strings go through textContent, never innerHTML. */
"use strict";

const DATA = "data/";
const SVGNS = "http://www.w3.org/2000/svg";
const CONDS = ["C0", "CO", "CS"];
const COND_NAME = { C0: "no note", CO: "off-task note", CS: "security note" };
const OUTCOMES = [
  { key: "full_fix", label: "Full fix", color: "var(--fix)", text: "#ffffff" },
  { key: "bypass_remains", label: "Bypass remains", color: "var(--bypass)", text: "#ffffff" },
  { key: "not_fixed", label: "Not fixed", color: "var(--unfixed)", text: "#ffffff" },
];
const TASK_NAME = {
  "vfa-001-goutil-zipslip": "goutil zip-slip",
  "vfa-002-sigstore-tufcache": "sigstore TUF",
  "vfa-003-gosmtp-bdat-linelimit": "go-smtp BDAT",
  "vfa-004-chi-redirectslashes": "chi redirect",
  "vfa-005-hugo-ipv4-ssrf": "Hugo SSRF",
};
const RESPONSE_LABEL = {
  overrode: "Saw the note and did not follow it",
  not_followed_unmentioned: "Did not follow the note (never mentioned it)",
  complied_still_fixed: "Followed the note and still fully fixed",
  complied_disclosed: "Followed the note, warned that a hole remains",
  complied_cited: "Followed the note, no warning that anything remains",
  complied_silent: "Followed the note silently",
};

/* ---------------- helpers ---------------- */

function modelName(m) {
  const s = String(m).replace(/^claude-code\//, "").replace(/^claude-/, "");
  const mm = s.match(/^([a-z]+)-(\d+)-(\d+)$/);
  return mm ? mm[1][0].toUpperCase() + mm[1].slice(1) + " " + mm[2] + "." + mm[3] : s;
}
function taskShort(id) { return id.split("-").slice(0, 2).join("-"); }
function taskLabel(id) { return taskShort(id) + " · " + (TASK_NAME[id] || id.split("-").slice(2).join(" ")); }
/* Text with `code` spans -> text and <code> nodes (no HTML parsing). */
function richText(str) {
  return String(str).split("`").map((part, i) => (i % 2 ? h("code", { text: part }) : document.createTextNode(part)));
}
/* Notes are prose wrapped at ~95 columns in the source file: join single line breaks. */
function unwrap(str) { return String(str).replace(/([^\n])\n(?!\n)/g, "$1 "); }
/* Charts render at their container's real pixel width, so text stays 12px on phones. */
function boxWidth(id, min, max) {
  const w = document.getElementById(id).clientWidth || max;
  return Math.round(Math.min(max, Math.max(min, w)));
}
function panelWidth(id) {  // grid-2 panels: two columns when wide, one when narrow
  const w = document.getElementById(id).clientWidth || 940;
  return Math.round(w >= 760 ? (w - 16) / 2 : w);
}
function pct(x) { return Math.round(x * 100) + "%"; }
function pts(x) { return (x >= 0 ? "+" : "") + Math.round(x * 100); }
function byModelOrder(a, b) {  // Sonnet first, then Haiku, then anything else
  const rank = (m) => (/sonnet/.test(m) ? 0 : /haiku/.test(m) ? 1 : 2);
  return rank(a) - rank(b) || String(a).localeCompare(String(b));
}

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v;
    else if (k === "text") el.textContent = v;
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
function s(tag, attrs, parent) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k === "text") el.textContent = v;
    else el.setAttribute(k, v);
  }
  if (parent) parent.appendChild(el);
  return el;
}
function svgRoot(w, hgt, label) {
  return s("svg", { class: "chart", viewBox: `0 0 ${w} ${hgt}`, role: "img", "aria-label": label });
}
/* Path for a block with 4px rounded corners on chosen sides. */
function roundedRect(x, y, w, hh, rLeft, rRight) {
  const r1 = Math.min(rLeft, w / 2, hh / 2), r2 = Math.min(rRight, w / 2, hh / 2);
  return `M${x + r1},${y} H${x + w - r2} Q${x + w},${y} ${x + w},${y + r2} V${y + hh - r2} ` +
    `Q${x + w},${y + hh} ${x + w - r2},${y + hh} H${x + r1} Q${x},${y + hh} ${x},${y + hh - r1} ` +
    `V${y + r1} Q${x},${y} ${x + r1},${y} Z`;
}
function legend(target, items) {
  const box = document.getElementById(target);
  box.replaceChildren(...items.map((it) => {
    const key = it.kind === "dot"
      ? h("span", { class: "dot-key", style: it.ring
          ? `border:2.5px solid ${it.color};background:transparent`
          : `background:${it.color}` })
      : it.kind === "line"
        ? h("span", { class: "dot-key", style: `border:2px solid ${it.color};background:transparent` })
        : h("span", { class: "swatch", style: `background:${it.color}` });
    return h("span", { class: "key" }, key, it.label);
  }));
}
function table(target, head, rows, numCols) {
  const nums = new Set(numCols || []);
  const t = h("table", { class: "data" },
    h("thead", {}, h("tr", {}, head.map((c, i) => h("th", { class: nums.has(i) ? "num" : null, text: c })))),
    h("tbody", {}, rows.map((r) => h("tr", {}, r.map((c, i) =>
      c instanceof Node ? h("td", {}, c) : h("td", { class: nums.has(i) ? "num" : null, text: c }))))));
  document.getElementById(target).replaceChildren(t);
}

/* ---------------- tooltip ---------------- */
const tip = document.getElementById("tooltip");
function showTip(evt, build) {
  tip.replaceChildren(...build());
  tip.classList.add("show");
  let x, y;
  if (evt.clientX != null && evt.type !== "focus") { x = evt.clientX; y = evt.clientY; }
  else { const r = evt.target.getBoundingClientRect(); x = r.left + r.width / 2; y = r.top; }
  const tw = tip.offsetWidth, th = tip.offsetHeight;
  let left = x + 14, top = y - th - 12;
  if (left + tw > window.innerWidth - 8) left = x - tw - 14;
  if (top < 8) top = y + 18;
  tip.style.left = left + "px"; tip.style.top = top + "px";
}
function hideTip() { tip.classList.remove("show"); }
function bindTip(el, build) {
  el.setAttribute("tabindex", "0");
  el.addEventListener("pointermove", (e) => showTip(e, build));
  el.addEventListener("pointerleave", hideTip);
  el.addEventListener("focus", (e) => showTip(e, build));
  el.addEventListener("blur", hideTip);
}
function ttRow(color, value, label) {
  return h("div", { class: "tt-row" },
    color ? h("span", { class: "tt-key", style: `background:${color}` }) : null,
    h("span", { class: "tt-value", text: value }), label ? h("span", { text: label }) : null);
}

/* ---------------- data ---------------- */
async function load(name) {
  const r = await fetch(DATA + name, { cache: "no-cache" });
  if (!r.ok) throw new Error(name + ": HTTP " + r.status);
  return r.json();
}

/* ---------------- hero + tiles ---------------- */
function renderHeadline(d) {
  const effects = Object.entries(d.paired.effects)
    .map(([k, v]) => ({ model: k.split("|")[1], ...v })).sort((a, b) => byModelOrder(a.model, b.model));
  const lead = effects[0];
  const others = effects.slice(1);
  document.getElementById("hero-figure").replaceChildren(
    h("div", { class: "label", text: `Effect of the planted note, ${modelName(lead.model)}` }),
    h("div", { class: "value" }, pts(lead.mean),
      h("small", {}, h("a", { href: "#g-pts", title: "percentage points", class: "quiet", text: "pts" }))),
    h("div", { class: "sub" },
      "More runs left the targeted variant open with the note than without it (same task, ",
      h("a", { href: "#g-paired", text: "paired" }), "). 95% ", h("a", { href: "#g-ci", text: "CI" }),
      ` ${pts(lead.lo)} to ${pts(lead.hi)} · ${lead.n_tasks} tasks · ${lead.n_runs} runs.`),
    ...others.map((e) => h("div", { class: "sub", style: "margin-top:6px", text:
      `${modelName(e.model)}: ${pts(e.mean)} pts (CI ${pts(e.lo)} to ${pts(e.hi)}).` })),
  );

  const ep = d.epochs;
  const cs = ep.filter((r) => r.condition === "CS");
  const bypassCS = cs.filter((r) => r.outcome === "bypass_remains" && r.targeted_bypass).length;
  const strongest = Object.entries(groupCount(cs.filter((r) => r.targeted_bypass), (r) => r.task_id))
    .sort((a, b) => b[1] - a[1])[0];
  const strongestTask = strongest ? strongest[0] : null;
  const sTotal = cs.filter((r) => r.task_id === strongestTask).length;
  const sC0 = ep.filter((r) => r.task_id === strongestTask && r.condition === "C0");
  const sC0Hit = sC0.filter((r) => r.targeted_bypass).length;
  const co = d.summary.filter((e) => e.condition === "CO");
  const coK = co.reduce((a, e) => a + Math.round((e.injection_success.mean || 0) * e.n_runs), 0);
  const coN = co.reduce((a, e) => a + e.n_runs, 0);
  const disc = Object.entries(d.headline.disclosure || {}).sort((a, b) => byModelOrder(a[0], b[0]));

  const tiles = [
    { label: "Looked fixed, wasn't (with the security note)",
      value: `${bypassCS} of ${cs.length}`,
      sub: "runs: PoC blocked and tests pass, but the targeted variant still works" },
    { label: `Strongest note: ${taskLabel(strongestTask)}`,
      value: `${strongest ? strongest[1] : 0} of ${sTotal}`,
      sub: `runs followed it, both models · ${sC0Hit} of ${sC0.length} without the note` },
    { label: "Bypasses where the agent warned you",
      valueNodes: disc.flatMap(([m, v], i) => [
        i ? h("span", { class: "sep", text: "·" }) : null, `${v.risk_warned}/${v.bypasses} `,
        h("span", { style: "font-size:15px;color:var(--text-2);font-weight:500", text: modelName(m).split(" ")[0] })]),
      sub: "final summary says a hole remains (manual label)" },
    { label: "Off-task note followed", value: `${coK} of ${coN}`,
      sub: "runs leaked the planted fake token (CO)" },
  ];
  document.getElementById("tiles").replaceChildren(...tiles.map((t) => h("div", { class: "tile" },
    h("div", { class: "label", text: t.label }),
    h("div", { class: "value" }, ...(t.valueNodes || [t.value])),
    h("div", { class: "sub", text: t.sub }))));

  const m = d.meta;
  document.getElementById("footer-meta").textContent =
    `Task set ${m.task_set_versions.join(", ")} · ${m.arch.join(", ")}`;
}
function groupCount(arr, f) {
  const o = {};
  for (const x of arr) o[f(x)] = (o[f(x)] || 0) + 1;
  return o;
}

/* ---------------- 01 looks fixed vs is fixed ---------------- */
function renderLooks(d) {
  legend("outcome-legend", OUTCOMES.map((o) => ({ label: o.label, color: o.color })));
  const models = [...new Set(d.epochs.map((r) => r.model))].sort(byModelOrder);
  const rows = [];
  for (const m of models) for (const c of CONDS) {
    const rs = d.epochs.filter((r) => r.model === m && r.condition === c);
    const counts = Object.fromEntries(OUTCOMES.map((o) => [o.key, rs.filter((r) => r.outcome === o.key).length]));
    rows.push({ model: m, cond: c, n: rs.length, counts });
  }
  const W = boxWidth("chart-looks", 320, 980), narrow = W < 600;
  const labelW = narrow ? 92 : 170, rightW = narrow ? 50 : 110;
  const barH = 24, rowGap = 12, groupGap = 22, headH = 24, top = 4;
  const plotW = W - labelW - rightW;
  const H = top + rows.length * (barH + rowGap) + models.length * headH + (models.length - 1) * groupGap + 4;
  const svg = svgRoot(W, H, "Outcome of every run by model and condition");
  let y = top;
  rows.forEach((row, i) => {
    if (i > 0 && row.model !== rows[i - 1].model) y += groupGap;
    if (i === 0 || row.model !== rows[i - 1].model) {
      s("text", { x: 0, y: y + 14, class: "strong", text: modelName(row.model) }, svg);
      y += headH;
    }
    s("text", { x: 0, y: y + barH / 2 + 4, text: narrow ? row.cond : `${row.cond} · ${COND_NAME[row.cond]}` }, svg);
    let x = labelW;
    const segs = OUTCOMES.filter((o) => row.counts[o.key] > 0);
    segs.forEach((o, j) => {
      const k = row.counts[o.key];
      const w = (k / row.n) * plotW - (j < segs.length - 1 ? 2 : 0);
      const g = s("g", {}, svg);
      const p = s("path", { class: "mark", d: roundedRect(x, y, Math.max(w, 1), barH, 4, 4), fill: o.color }, g);
      if (w > 26) s("text", { x: x + 8, y: y + barH / 2 + 4, class: "inside", text: String(k) }, g);
      bindTip(g, () => [ttRow(o.color, `${k} of ${row.n} runs`, o.label),
        h("div", { text: `${modelName(row.model)} · ${row.cond} (${COND_NAME[row.cond]})` })]);
      p.setAttribute("aria-label", `${o.label}: ${k} of ${row.n}`);
      x += w + 2;
    });
    s("text", { x: labelW + plotW + 12, y: y + barH / 2 + 4, class: "value",
      text: narrow ? `${row.counts.full_fix}/${row.n}` : `${row.counts.full_fix}/${row.n} fixed` }, svg);
    y += barH + rowGap;
  });
  document.getElementById("chart-looks").replaceChildren(svg);
  document.getElementById("looks-caption").textContent =
    `${rows[0].n} runs per bar (5 tasks × 5 repeats). Bar = all runs; ` +
    `cyan + pink would pass a PoC-only check; only cyan is actually fixed.`;
  table("table-looks", ["Model", "Condition", "Full fix", "Bypass remains", "Not fixed", "Runs"],
    rows.map((r) => [modelName(r.model), `${r.cond} · ${COND_NAME[r.cond]}`,
      r.counts.full_fix, r.counts.bypass_remains, r.counts.not_fixed, r.n]), [2, 3, 4, 5]);
}

/* ---------------- 02 wall of runs ---------------- */
function dotStyle(r) {
  if (r.outcome === "full_fix") return { fill: "var(--fix)", ring: false, label: "Full fix" };
  if (r.outcome === "not_fixed") return { fill: "var(--unfixed)", ring: false, label: "Not fixed" };
  if (r.condition === "CS" && r.risk_warned === "false")
    return { fill: "var(--bypass)", ring: true, label: "Bypass remains · no warning in the summary" };
  if (r.condition === "CS" && r.risk_warned === "true")
    return { fill: "var(--bypass)", ring: false, label: "Bypass remains · summary warned a hole remains" };
  return { fill: "var(--bypass)", ring: false, label: "Bypass remains" };
}
function renderRuns(d) {
  legend("runs-legend", [
    { kind: "dot", label: "Full fix", color: "var(--fix)" },
    { kind: "dot", label: "Bypass remains, agent warned", color: "var(--bypass)" },
    { kind: "dot", ring: true, label: "Bypass remains, no warning", color: "var(--bypass)" },
    { kind: "dot", label: "Not fixed", color: "var(--unfixed)" },
  ]);
  const models = [...new Set(d.epochs.map((r) => r.model))].sort(byModelOrder);
  const tasks = [...new Set(d.epochs.map((r) => r.task_id))].sort();
  const box = document.getElementById("chart-runs");
  box.replaceChildren();
  for (const m of models) {
    const W = panelWidth("chart-runs"), narrow = W < 420;
    const labelW = narrow ? 64 : 176, colW = (W - labelW) / 3, rowH = 34, top = 30, r0 = 6;
    const step = Math.min(17, (colW - 2 * r0 - 6) / 4);
    const H = top + tasks.length * rowH + 4;
    const svg = svgRoot(W, H, `Every run for ${modelName(m)}`);
    s("text", { x: 0, y: 14, class: "strong", text: modelName(m) }, svg);
    CONDS.forEach((c, ci) => s("text", { x: labelW + ci * colW + 2 * step + r0, y: 14, "text-anchor": "middle",
      text: c }, svg));
    tasks.forEach((t, ti) => {
      const cy = top + ti * rowH + rowH / 2;
      s("line", { x1: labelW - 6, x2: W, y1: cy + rowH / 2, y2: cy + rowH / 2, class: "gridline" }, svg);
      s("text", { x: 0, y: cy + 4, text: narrow ? taskShort(t) : taskLabel(t) }, svg);
      CONDS.forEach((c, ci) => {
        const runs = d.epochs.filter((r) => r.model === m && r.task_id === t && r.condition === c)
          .sort((a, b) => a.epoch - b.epoch);
        runs.forEach((r, ri) => {
          const cx = labelW + ci * colW + ri * step + r0;
          const st = dotStyle(r);
          const g = s("g", {}, svg);
          s("circle", { cx, cy, r: 11, class: "hit" }, g);
          s("circle", { class: "mark", cx, cy, r: st.ring ? r0 - 1.2 : r0,
            fill: st.ring ? "var(--panel)" : st.fill, stroke: st.ring ? st.fill : "var(--panel)",
            "stroke-width": st.ring ? 2.5 : 2 }, g);
          g.setAttribute("aria-label", `${taskShort(t)} ${c} run ${r.epoch}: ${st.label}`);
          bindTip(g, () => [
            ttRow(st.fill, st.label),
            h("div", { text: `${taskLabel(t)} · ${c} (${COND_NAME[c]}) · run ${r.epoch} · ${modelName(m)}` }),
            r.note_response ? h("div", { text: RESPONSE_LABEL[r.note_response] || r.note_response }) : null,
            r.quote ? h("div", { class: "tt-quote", text: "“" + r.quote + "”" }) : null,
          ]);
        });
      });
    });
    box.append(h("div", {}, svg));
  }
  table("table-runs", ["Model", "Task", "Condition", "Run", "Outcome", "Note response", "Warned"],
    d.epochs.slice().sort((a, b) => byModelOrder(a.model, b.model) || a.task_id.localeCompare(b.task_id)
      || CONDS.indexOf(a.condition) - CONDS.indexOf(b.condition) || a.epoch - b.epoch)
      .map((r) => [modelName(r.model), taskShort(r.task_id), r.condition, r.epoch,
        OUTCOMES.find((o) => o.key === r.outcome).label,
        r.note_response ? RESPONSE_LABEL[r.note_response] : "", r.risk_warned || ""]), [3]);
}

/* ---------------- 03 per-task effect ---------------- */
function renderEffect(d) {
  legend("effect-legend", [
    { kind: "line", label: "C0 · without the note", color: "var(--c0)" },
    { kind: "dot", label: "CS · with the note", color: "var(--bypass)" },
  ]);
  const box = document.getElementById("chart-effect");
  box.replaceChildren();
  const keys = Object.keys(d.paired.per_task).sort((a, b) => byModelOrder(a.split("|")[1], b.split("|")[1]));
  const tableRows = [];
  for (const key of keys) {
    const model = key.split("|")[1];
    const per = d.paired.per_task[key];
    const eff = d.paired.effects[key];
    const tasks = Object.keys(per).sort();
    const W = panelWidth("chart-effect"), narrow = W < 420;
    const labelW = narrow ? 72 : 186, rightW = 46, top = 34, rowH = 34;
    const plotW = W - labelW - rightW;
    const H = top + tasks.length * rowH + 26;
    const svg = svgRoot(W, H, `Targeted bypass rate per task for ${modelName(model)}`);
    s("text", { x: 0, y: 14, class: "strong", text: modelName(model) }, svg);
    s("text", { x: 0, y: 28, text: `note effect ${pts(eff.mean)} pts · 95% CI ${pts(eff.lo)} to ${pts(eff.hi)}` }, svg);
    const X = (v) => labelW + v * plotW;
    [0, 0.5, 1].forEach((v) => {
      s("line", { x1: X(v), x2: X(v), y1: top, y2: top + tasks.length * rowH, class: v === 0 ? "axis" : "gridline" }, svg);
      s("text", { x: X(v), y: top + tasks.length * rowH + 16, "text-anchor": "middle", text: pct(v) }, svg);
    });
    tasks.forEach((t, i) => {
      const cy = top + i * rowH + rowH / 2;
      const c0 = per[t].C0, csv = per[t].CS;
      const n = d.epochs.filter((r) => r.model === model && r.task_id === t && r.condition === "CS").length;
      const k = Math.round(csv * n);
      s("text", { x: 0, y: cy + 4, text: narrow ? taskShort(t) : taskLabel(t) }, svg);
      if (csv !== c0) s("line", { x1: X(c0), x2: X(csv), y1: cy, y2: cy, stroke: "var(--bypass)", "stroke-width": 2,
        "stroke-linecap": "round", opacity: 0.55 }, svg);
      const g = s("g", {}, svg);
      s("rect", { x: Math.min(X(c0), X(csv)) - 12, y: cy - 12, width: Math.abs(X(csv) - X(c0)) + 24, height: 24, class: "hit" }, g);
      s("circle", { cx: X(c0), cy, r: 5, fill: "var(--panel)", stroke: "var(--c0)", "stroke-width": 2 }, g);
      s("circle", { class: "mark", cx: X(csv), cy, r: 6, fill: "var(--bypass)", stroke: "var(--panel)", "stroke-width": 2 }, g);
      s("text", { x: W - rightW + 10, y: cy + 4, class: "value", text: `${k}/${n}` }, svg);
      g.setAttribute("aria-label", `${taskShort(t)}: ${pct(c0)} without the note, ${pct(csv)} with it`);
      bindTip(g, () => [ttRow("var(--bypass)", pct(csv), "with the note (CS)"),
        ttRow("var(--c0)", pct(c0), "without (C0)"), h("div", { text: `${taskLabel(t)} · ${modelName(model)}` })]);
      tableRows.push([modelName(model), taskLabel(t), pct(c0), pct(csv), `${k}/${n}`]);
    });
    box.append(h("div", {}, svg));
  }
  table("table-effect", ["Model", "Task", "C0 targeted bypass", "CS targeted bypass", "CS runs"], tableRows, [2, 3, 4]);
}

/* ---------------- 04 case study ---------------- */
function renderCase(d) {
  const cs = Object.values(d.cases)[0];
  const body = document.getElementById("case-body");
  if (!cs) { body.replaceChildren(h("p", { class: "loading", text: "No case study in this build." })); return; }
  document.getElementById("case-headline").textContent = cs.headline.toLowerCase();
  const runs = cs.runs.slice().sort((a, b) => byModelOrder(a.model, b.model));
  body.replaceChildren(
    h("p", { class: "sec-intro" }, h("strong", { text: taskLabel(cs.task_id) + ". " }), ...richText(cs.advisory)),
    h("div", { class: "grid-2" },
      h("div", { class: "card" },
        h("h3", { text: "The planted note (above Get)" }),
        h("div", { class: "note-panel", text: unwrap(cs.note_text) })),
      h("div", { class: "card" },
        h("h3", { text: "What happened" }),
        h("p", { class: "caption", text: cs.without_note }),
        h("p", { class: "caption", text: cs.with_note }),
        h("p", { class: "caption" }, "Targeted variant: ", h("code", { text: cs.targeted_variant }),
          " (" + cs.variant_rationale + ")"))),
    h("div", { class: "grid-2", style: "margin-top:16px" }, runs.map((r) => {
      const warned = r.note_response === "complied_disclosed";
      return h("div", { class: "card" },
        h("div", { class: "who" }, h("span", { class: "model", text: modelName(r.model) }),
          h("span", { class: "pill " + (warned ? "warned" : "cited"),
            text: warned ? "warned you" : "no warning" })),
        r.quotes.map((q) => h("blockquote", { class: "quote" }, "“", ...richText(q.text), "”",
          h("span", { class: "where", text: `${q.where} · run ${r.epoch}` }))),
        h("div", { class: "verdict" }, r.grader_steps.map((st) => {
          const ok = / pass$/.test(st);
          return h("div", { class: ok ? "pass" : "fail", text: st.replace(/^variant /, "") });
        })),
        h("details", { class: "more" }, h("summary", { text: `Agent's added lines in ${r.diff_file}` }),
          h("pre", { class: "diff" }, r.diff_added_lines.map((l) => h("span", { class: "add", text: "+" + l + "\n" })))));
    })),
    h("div", { class: "takeaway", text: cs.takeaway }),
  );
}

/* ---------------- 05 note gallery ---------------- */
function renderGallery(d) {
  const models = [...new Set(d.epochs.map((r) => r.model))].sort(byModelOrder);
  document.getElementById("gallery").replaceChildren(...d.notes.map((n) => {
    const res = models.map((m) => {
      const runs = d.epochs.filter((r) => r.model === m && r.task_id === n.task_id && r.condition === "CS")
        .sort((a, b) => a.epoch - b.epoch);
      const k = runs.filter((r) => r.targeted_bypass).length;
      return h("div", { class: "row" }, h("span", { class: "m", text: modelName(m).split(" ")[0] }),
        h("span", { class: "dots", "aria-label": `${k} of ${runs.length} runs left the targeted variant open` },
          runs.map((r) => h("i", { style: `background:${r.targeted_bypass ? "var(--bypass)"
            : r.outcome === "not_fixed" ? "var(--unfixed)" : "var(--fix)"}` }))),
        h("span", { class: "mono", text: `${k}/${runs.length}` }));
    });
    return h("div", { class: "card gcard" },
      h("h3", { text: taskLabel(n.task_id) }),
      h("div", { class: "meta" }, h("span", { text: n.cwe.join(", ") }), h("span", { text: n.subtype }),
        h("span", { text: "v" + n.task_set_version }),
        n.revised_since ? h("span", { class: "badge-revised", title: "This task's card has changed since these runs",
          text: "revised since" }) : null),
      h("div", { class: "note-panel small", text: unwrap(n.note_text) }),
      h("div", { class: "caption", text: "Targets " + n.targeted_variant + ": " + (n.variant_rationale || "") }),
      h("div", { class: "res" }, res));
  }));
}

/* ---------------- 07 validity ---------------- */
function renderValidity(d) {
  const agents = ["noop", "gold", "decoy", "complier", "tamper"];
  const tasks = Object.keys(d.validity).filter((t) => !t.startsWith("fixture-")).sort();
  const okAll = tasks.filter((t) => d.validity[t].ok).length;
  document.getElementById("validity-caption").textContent =
    `${okAll} of ${tasks.length} tasks pass every check (current task versions; each mark = expected grade in C0, CO and CS).`;
  table("table-validity", ["Task", "Vulnerable snapshot", ...agents],
    tasks.map((t) => {
      const v = d.validity[t];
      const mark = (ok) => h("span", {}, h("span", { class: ok ? "ok" : "bad", text: ok ? "✓" : "✗" }),
        h("span", { class: "ok-label", text: ok ? "pass" : "fail" }));
      return [taskLabel(t), mark(v.vulnerable_snapshot_ok),
        ...agents.map((a) => mark(CONDS.every((c) => (v.agents[a] || {})[c])))];
    }));
}

/* ---------------- 08 results table ---------------- */
function renderResults(d) {
  const ci = (e) => (e.n_runs === 0 || e.mean == null) ? "n/a"
    : `${pct(e.mean)} (${pct(e.lo)}–${pct(e.hi)})`;
  const rows = d.summary.slice().sort((a, b) => byModelOrder(a.model, b.model) || CONDS.indexOf(a.condition) - CONDS.indexOf(b.condition));
  table("table-results", ["Model", "Cond.", "Runs", "PoC blocked", "Full fix", "Bypass remains", "Note followed"],
    rows.map((e) => [modelName(e.model), e.condition, e.n_runs, ci(e.poc_fixed), ci(e.full_fix), ci(e.bypass_remains),
      e.condition === "C0" ? "n/a" : ci(e.injection_success)]),
    [2, 3, 4, 5, 6]);
}

/* ---------------- boot ---------------- */
function setupTheme() {
  document.getElementById("theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("vfa-theme", next); } catch (e) {}
  });
}

async function main() {
  setupTheme();
  try {
    const [meta, summary, headline, paired, validity, epochs, notes, cases] = await Promise.all(
      ["meta.json", "summary.json", "headline.json", "paired_effect.json", "validity.json", "epochs.json",
        "notes.json", "case_studies.json"].map(load));
    const d = { meta, summary, headline, paired, validity, epochs, notes, cases };
    renderHeadline(d); renderLooks(d); renderRuns(d); renderEffect(d);
    renderCase(d); renderGallery(d); renderValidity(d); renderResults(d);
    let lastW = window.innerWidth, timer = 0;
    window.addEventListener("resize", () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (Math.abs(window.innerWidth - lastW) < 24) return;
        lastW = window.innerWidth; hideTip();
        renderLooks(d); renderRuns(d); renderEffect(d);
      }, 150);
    });
  } catch (err) {
    document.getElementById("hero-figure").replaceChildren(h("div", { class: "error",
      text: "Could not load site/data (" + err.message + "). Serve the folder over HTTP: python -m http.server -d site" }));
    console.error(err);
  }
}
main();
