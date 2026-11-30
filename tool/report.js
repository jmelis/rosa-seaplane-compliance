"use strict";
const data = JSON.parse(document.querySelector("#data").textContent);
const { sdr, metrics, run, catalog, entries, rules, ksi } = data;
const main = document.querySelector("main");
const tabs = [
  "Overview",
  "KSIs",
  "Rules",
  "Checks",
  "Findings",
  "History",
  "SDR JSON",
];
const ids = { KSIs: "ksiId", Rules: "frrID" };
const rows = {
  KSIs: sdr.keySecurityIndicators,
  Rules: sdr.fedRampRequirements,
};
const impl = {
  KSIs: "ksiImplementationStatus",
  Rules: "frrImplementationStatus",
};
const statuses = ["Implemented", "Partially Implemented", "Not Implemented"];
function el(tag, text, cls) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (cls) node.className = cls;
  return node;
}
function route(tab, key) {
  return "#" + [tab, key].filter(Boolean).map(encodeURIComponent).join("/");
}
function link(tab, key, title) {
  const a = el("a", title || key || tab);
  a.href = route(tab, key);
  return a;
}
function add(tag, value, parent = main, cls) {
  const node = el(tag, value, cls);
  parent.append(node);
  return node;
}
function chip(word) {
  return el("span", word.replace("_", " "), "chip");
}
function checksFor(key) {
  return Object.keys(catalog).filter((c) =>
    catalog[c].requirements.some((r) => r.id === key),
  );
}
function textState(key) {
  const e = entries[key];
  return !e || !(e.measures || e.implementation)
    ? "missing"
    : e.reviewed
      ? "reviewed"
      : "draft";
}
function result(key) {
  return run.checks[key]?.result || "not_run";
}
function series(values, days, calendar = false) {
  const strip = el("span", undefined, calendar ? "calendar" : "strip");
  for (const d of days) {
    const v = values[d] || "not_run";
    const cell = el("span", undefined, "cell " + v);
    cell.title = d + " · " + v.replace("_", " ");
    cell.setAttribute("aria-label", cell.title);
    strip.append(cell);
  }
  return strip;
}
function legend() {
  const box = add("p", undefined, main, "legend");
  for (const state of ["pass", "fail", "unknown", "not_run"])
    box.append(el("i", undefined, "cell " + state), state.replace("_", " "));
}
function table(headers, values, parent = main) {
  const tbl = add("table", undefined, add("div", undefined, parent, "scroll"));
  const tr = tbl.createTHead().insertRow();
  const body = tbl.createTBody();
  function draw() {
    body.replaceChildren();
    for (const record of values) {
      const row = body.insertRow();
      for (const value of record)
        row
          .insertCell()
          .append(value instanceof Node ? value : String(value ?? ""));
    }
  }
  headers.forEach((name, i) => {
    const button = add("button", name, add("th", undefined, tr));
    let direction = 1;
    button.title = "Sort by " + name;
    button.onclick = () => {
      const text = (v) => String(v?.textContent ?? v);
      values.sort(
        (a, b) =>
          direction *
          text(a[i]).localeCompare(text(b[i]), undefined, { numeric: true }),
      );
      direction *= -1;
      draw();
    };
  });
  draw();
}
function targetTable(key) {
  const targets = Object.entries(run.checks[key]?.targets || {});
  if (!targets.length)
    return add(
      "p",
      run.checks[key] ? "No configured targets." : "Check did not run.",
    );
  table(
    ["Target", "Result"],
    targets.map(([name, t]) => [name, chip(t.result)]),
  );
}
function overview() {
  add(
    "p",
    run.environment +
      " · Run " +
      run.run_id +
      " · Evidence day " +
      run.covers_date,
  );
  for (const msg of data.alarms) add("p", msg, main, "notice");
  const stats = add("div", undefined, main, "stats");
  for (const [name, items, states] of [
    ...Object.keys(rows).map((t) => [
      t,
      rows[t].map((r) => r[impl[t]]),
      statuses,
    ]),
    [
      "Checks",
      Object.keys(catalog).map(result),
      ["pass", "fail", "incomplete", "error", "not_run"],
    ],
  ]) {
    const card = add("section", undefined, stats, "card");
    add("h3", name, card);
    for (const state of states)
      add(
        "div",
        items.filter((i) => i === state).length +
          "  " +
          state.replace("_", " "),
        card,
      );
  }
  add("h3", "Share of KSIs passing · last 30 days");
  const strip = add("div", undefined, main, "strip");
  for (const day of metrics.days.slice(-30)) {
    const count = Object.values(metrics.ksis).filter(
      (k) => k.daily[day] === "pass",
    ).length;
    const total = rows.KSIs.length;
    const cell = add("span", undefined, strip, "cell");
    cell.style.background =
      "color-mix(in srgb,var(--pass) " +
      (count / total) * 100 +
      "%,var(--not_run))";
    cell.style.width = "12px";
    cell.title = day + " · " + count + " of " + total + " passing";
  }
}
function selectFilter(parent, name, values) {
  const label = add("label", name, parent);
  const select = add("select", undefined, label);
  for (const value of ["", ...values]) {
    const option = add("option", value || "All", select);
    option.value = value;
  }
  return select;
}
function listRequirements(tab) {
  const isKsi = tab === "KSIs",
    source = isKsi ? ksi : rules,
    group = isKsi ? "family" : "ruleset";
  const filters = add("div", undefined, main, "filters");
  const family = selectFilter(
    filters,
    isKsi ? "Family" : "Ruleset",
    [...new Set(Object.values(source).map((r) => r[group]))].sort(),
  );
  const state = selectFilter(filters, "Implementation status", statuses);
  const wrapper = add("div");
  function draw() {
    wrapper.replaceChildren();
    const displayed = [];
    for (const row of rows[tab]) {
      const id = row[ids[tab]],
        req = source[id],
        status = row[impl[tab]],
        checks = checksFor(id);
      if (
        (state.value && status !== state.value) ||
        (family.value && req[group] !== family.value)
      )
        continue;
      const c = el("div");
      for (const key of checks)
        c.append(link("Checks", key), chip(result(key)), el("br"));
      const first = [link(tab, id), req.name, status];
      displayed.push(
        isKsi
          ? [
              ...first,
              checks.length + (checks.length < 2 ? " · below 2" : ""),
              c,
              series(metrics.ksis[id].daily, metrics.days.slice(-30)),
              textState(id),
            ]
          : [...first, req.ruleset, req.force, textState(id), c],
      );
    }
    table(
      isKsi
        ? [
            "KSI",
            "Name",
            "Status",
            "Check count",
            "Latest results",
            "Last 30 days",
            "Text",
          ]
        : ["Rule", "Name", "Status", "Ruleset", "Force", "Text", "Checks"],
      displayed,
      wrapper,
    );
  }
  family.onchange = state.onchange = draw;
  draw();
  if (!isKsi) {
    add("h3", "Not applicable");
    table(["Rule", "Reason"], Object.entries(data.exclusions));
  }
}
function details(tab, id) {
  const isKsi = tab === "KSIs",
    req = (isKsi ? ksi : rules)[id],
    entry = entries[id] || {};
  add("h2", req.name);
  add("p", req.statement || "No Class C statement.");
  if (req.following_information)
    add(
      "pre",
      typeof req.following_information === "string"
        ? req.following_information
        : JSON.stringify(req.following_information, null, 2),
    );
  add(
    "p",
    rows[tab].find((r) => r[ids[tab]] === id)[impl[tab]] +
      " · Text " +
      textState(id),
  );
  for (const field of isKsi
    ? ["measures", "automation", "validation", "gaps"]
    : ["implementation", "verification", "validation", "evidence"]) {
    add("h3", field[0].toUpperCase() + field.slice(1));
    const value = entry[field];
    if (Array.isArray(value))
      for (const v of value)
        add(
          "p",
          typeof v === "string" ? v : v.description + " · " + v.location,
        );
    else add("p", value || "Not yet written.");
  }
  for (const key of checksFor(id)) {
    add("h3").append(link("Checks", key));
    add("p", catalog[key].requirements.find((r) => r.id === id).why);
    targetTable(key);
  }
  if (isKsi) {
    add("h3", "Last 365 days");
    legend();
    main.append(series(metrics.ksis[id].daily, metrics.days, true));
  }
}
function findings(key) {
  const check = run.checks[key];
  if (!check) return;
  const groups = { violation: [], incomplete: [], error: [] };
  if (!Object.keys(check.targets).length)
    groups.error.push(["No targets", "No configured targets.", ""]);
  for (const [name, t] of Object.entries(check.targets)) {
    if (t.error) groups.error.push([name, t.error, ""]);
    for (const d of t.denials || []) {
      const rule = catalog[key]?.rules[d.rule] || {};
      groups[d.kind].push([
        name,
        (rule.title || d.rule) + " · " + d.message,
        rule.fix || "",
      ]);
    }
  }
  for (const [kind, items] of Object.entries(groups))
    if (items.length) {
      add("h3", key + " · " + kind);
      table(["Target", "Finding", "Fix"], items);
    }
}
function checkDetail(key) {
  const check = catalog[key];
  add("h2", check.title);
  add("p", check.description);
  add("p", check.kind + " · " + check.targets + " · " + check.frequency);
  add("h3", "Requirements");
  for (const r of check.requirements)
    add("p").append(link(ksi[r.id] ? "KSIs" : "Rules", r.id), " · " + r.why);
  add("h3", "Limits");
  const ul = add("ul");
  for (const line of check.limits) add("li", line, ul);
  table(
    ["Rule", "Kind", "Title", "Fix"],
    Object.entries(check.rules).map(([k, r]) => [k, r.kind, r.title, r.fix]),
  );
  add("h3", "Latest results");
  targetTable(key);
  findings(key);
  add("p", "checks/" + key + "/collect · checks/" + key + "/policy.rego");
  add("h3", "Last 30 days");
  main.append(series(data.checkDays[key], metrics.days.slice(-30)));
}
function historyTab() {
  const scale = selectFilter(main, "Window", ["30 days", "365 days"]);
  scale.remove(0);
  legend();
  const grid = add("div");
  function draw() {
    grid.replaceChildren();
    const days = metrics.days.slice(-parseInt(scale.value, 10));
    table(
      ["KSI", days[0] + " through " + days.at(-1)],
      Object.entries(metrics.ksis).map(([k, m]) => [
        link("KSIs", k),
        series(m.daily, days),
      ]),
      grid,
    );
  }
  scale.onchange = draw;
  draw();
}
function render() {
  const [tab = "Overview", key] = location.hash
    .slice(1)
    .split("/")
    .filter(Boolean)
    .map(decodeURIComponent);
  const nav = document.querySelector("nav");
  nav.replaceChildren();
  for (const item of tabs) {
    const a = link(item);
    if (item === tab) a.setAttribute("aria-current", "page");
    nav.append(a);
  }
  main.replaceChildren();
  add("h2", key || tab);
  if (key && rows[tab]?.some((r) => r[ids[tab]] === key)) details(tab, key);
  else if (key && tab === "Checks" && Object.hasOwn(catalog, key))
    checkDetail(key);
  else if (rows[tab]) listRequirements(tab);
  else if (tab === "Checks")
    table(
      ["Check", "Title", "Kind", "Targets", "Latest results"],
      Object.entries(catalog).map(([k, c]) => [
        link(tab, k),
        c.title,
        c.kind,
        c.targets,
        Object.entries(run.checks[k]?.targets || {})
          .map(([n, t]) => n + " · " + t.result)
          .join(", ") || result(k),
      ]),
    );
  else if (tab === "Findings") {
    Object.keys(run.checks).forEach(findings);
    if (main.children.length === 1) add("p", "No findings in the latest run.");
  } else if (tab === "History") historyTab();
  else if (tab === "SDR JSON") add("pre", JSON.stringify(sdr, null, 2));
  else overview();
}
addEventListener("hashchange", render);
render();
