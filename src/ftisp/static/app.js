"use strict";

// ── Vocabulary ─────────────────────────────────────────────────────────────────────────────
const AGGS = [
  ["fedavg", "FedAvg", "Plain weighted average — the baseline"],
  ["median", "Median", "Coordinate-wise median of all updates"],
  ["trimmed_mean", "Trimmed mean", "Drop the most extreme 30%, average the rest"],
  ["krum", "Krum", "Keep the single most central update"],
  ["multi_krum", "Multi-Krum", "Average the most central updates"],
  ["feature_clip", "Feature clipping", "Cap each input feature's share of an update"],
  ["flame", "FLAME", "Keep the largest cluster of similar updates"],
  ["foolsgold", "FoolsGold", "Down-weight organizations that look alike"],
];
const AGG_LABELS = Object.fromEntries(AGGS.map(([k, l]) => [k, l]));
const METRICS = [
  ["detection_rate", "c-detected"],
  ["backdoor_success", "c-backdoor"],
  ["false_alarm_rate", "c-false"],
  ["accuracy", "c-acc"],
];

const $ = (id) => document.getElementById(id);
const form = $("controls");
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const pct = (v) => (v === null || v === undefined ? "–" : `${(v * 100).toFixed(1)}%`);
const orgName = (cid) => `Org ${cid + 1}`;
const median = (xs) => {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};

let socket = null;
// Lines on the charts are comparable only when everything but the aggregator is equal.
let comparison = { signature: null, attackStart: null, rounds: 30, backdoor: false, runs: {} };
let current = null;

// ── Session ────────────────────────────────────────────────────────────────────────────────
async function loadSession() {
  const response = await fetch("/api/session");
  if (response.status === 401) return location.assign("/login?next=/");
  const session = await response.json();
  if (session.sign_in) {
    $("signout").hidden = false;
    $("who").textContent = session.user;
  }
}

async function signedOut() {
  const response = await fetch("/api/session");
  if (response.status === 401) {
    location.assign("/login?next=/");
    return true;
  }
  return false;
}

// ── Controls ───────────────────────────────────────────────────────────────────────────────
function buildAggregators() {
  const box = $("aggs");
  box.replaceChildren();
  for (const [key, label, what] of AGGS) {
    const row = document.createElement("label");
    row.className = "agg";
    row.innerHTML = `<input type="radio" name="aggregator" value="${key}">` +
      `<span class="swatch" data-agg="${key}"></span><span class="name"></span><span class="what"></span>`;
    row.querySelector(".name").textContent = label;
    row.querySelector(".what").textContent = what;
    box.append(row);
  }
  form.elements.namedItem("aggregator").value = "fedavg";
}

function setField(name, value) {
  const field = form.elements.namedItem(name);
  if (!field) return;
  if (field instanceof RadioNodeList) {
    for (const radio of field) {
      radio.checked = radio.value === String(value) || Number(radio.value) === Number(value);
    }
  } else {
    field.value = String(value);
  }
}

function get(name) {
  return form.elements.namedItem(name).value;
}

function params() {
  const attack = get("attack");
  return {
    aggregator: get("aggregator"),
    partition: get("partition"),
    privacy: get("privacy"),
    alpha: 0.5,
    n_clients: Number(get("n_clients")),
    rounds: Number(get("rounds")),
    attack,
    n_malicious: attack === "none" ? 0 : Number(get("n_malicious")),
    boost: attack === "none" ? 1 : Number(get("boost")),
    attack_start_round: Number(get("attack_start_round")),
  };
}

function problems(p) {
  if (p.attack === "none") return null;
  if (2 * p.n_malicious >= p.n_clients) {
    return `Attackers must be fewer than half of the ${p.n_clients} organizations (at most ${Math.ceil(p.n_clients / 2) - 1}).`;
  }
  if (p.n_malicious === 0) return "Choose at least one attacker, or set the attack to None.";
  if (p.attack_start_round > p.rounds) return `The attack starts after the last round (${p.rounds}).`;
  return null;
}

function sync() {
  const p = params();
  $("attack-details").disabled = p.attack === "none";
  // Secure aggregation hides individual updates, so only FedAvg can aggregate them.
  const secure = p.privacy === "secure";
  $("lock-note").hidden = !secure;
  for (const radio of form.elements.namedItem("aggregator")) radio.disabled = secure && radio.value !== "fedavg";
  if (secure && p.aggregator !== "fedavg") setField("aggregator", "fedavg");
  const problem = problems(params());
  $("malicious-error").hidden = !problem;
  $("malicious-error").textContent = problem || "";
  $("run").disabled = Boolean(problem) || Boolean(socket);
  if (!current) drawIdleMap(Number(get("n_clients")) || 10);
}

for (const stepper of document.querySelectorAll("[data-stepper]")) {
  const input = stepper.querySelector("input");
  stepper.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-step]");
    if (!button) return;
    const next = Math.min(Number(input.max), Math.max(Number(input.min), Number(input.value) + Number(button.dataset.step)));
    input.value = String(next);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
  input.addEventListener("change", () => {
    const value = Math.round(Number(input.value));
    input.value = String(Math.min(Number(input.max), Math.max(Number(input.min), Number.isFinite(value) ? value : Number(input.min))));
    sync();
  });
}

// ── Presets: attack scenarios ──────────────────────────────────────────────────────────────
// A preset sets the situation — the attack and the federation — and leaves the defense to the
// Defense section, so the same scenario can be run under each aggregator and overlaid.
const SCENARIOS = [
  ["baseline_noniid", "No attack"],
  ["baseline_iid", "No attack, even data"],
  ["poison_fedavg", "Loud poisoning"],
  ["poison_stealthy_fedavg", "Quiet poisoning"],
  ["backdoor_fedavg", "Backdoor"],
];
let presets = {};

async function loadPresets() {
  const response = await fetch("/api/presets");
  if (response.status === 401) return location.assign("/login?next=/");
  presets = await response.json();
  const box = $("presets");
  box.replaceChildren();
  const chips = document.createElement("div");
  chips.className = "chips";
  for (const [name, label] of SCENARIOS) {
    if (!presets[name]) continue;
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = "chip";
    chip.dataset.preset = name;
    chip.setAttribute("aria-pressed", "false");
    chip.textContent = label;
    chips.append(chip);
  }
  box.append(chips);
}

$("presets").addEventListener("click", (event) => {
  const chip = event.target.closest(".chip");
  if (!chip) return;
  const { aggregator, ...values } = presets[chip.dataset.preset].values;
  for (const [key, value] of Object.entries(values)) setField(key, value);
  markPreset(chip.dataset.preset);
  sync();
});

function markPreset(name) {
  for (const chip of document.querySelectorAll("#presets .chip")) {
    chip.setAttribute("aria-pressed", String(chip.dataset.preset === name));
  }
  $("preset-state").textContent = name ? "" : "Custom";
}

// Changing the defense keeps the scenario; changing anything else makes it custom.
form.addEventListener("input", (event) => {
  if (!["aggregator", "privacy"].includes(event.target.name)) markPreset(null);
  sync();
});

// ── The federation map ─────────────────────────────────────────────────────────────────────
// Each organization sits at a fixed angle; only its distance from the server changes. That
// distance is its update's distance from the consensus (coordinate-wise median), relative to the
// typical organization — so the dashed ring is exactly where the server's flag rule cuts.
const SVG = "http://www.w3.org/2000/svg";
const C = 300;
const R_MIN = 78;
const R_MAX = 266;
const Q_CAP = 12;
const radius = (q) => R_MIN + (R_MAX - R_MIN) * Math.min(1, Math.log1p(Math.max(q, 0)) / Math.log1p(Q_CAP));
const map = { nodes: [], threshold: null, thresholdLabel: null, caption: null };

function el(name, attrs = {}, parent = null) {
  const node = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
  if (parent) parent.append(node);
  return node;
}

function drawMap(sizes) {
  const svg = $("map");
  for (const child of [...svg.children]) if (child.tagName !== "desc") child.remove();
  el("circle", { class: "m-guide", cx: C, cy: C, r: R_MAX + 14 }, svg);
  map.threshold = el("circle", { class: "m-threshold", cx: C, cy: C, r: radius(3) }, svg);
  // The label sits in the angular gap between the first two organizations, where no node can be.
  map.labelAngle = ((-90 + 180 / sizes.length) * Math.PI) / 180;
  map.thresholdLabel = el("text", { class: "m-threshold-label", "text-anchor": "start" }, svg);
  map.thresholdLabel.textContent = "FLAG THRESHOLD";
  const max = Math.max(...sizes);
  map.nodes = sizes.map((flows, cid) => {
    const angle = -90 + (360 * cid) / sizes.length;
    const arm = el("g", { transform: `translate(${C} ${C}) rotate(${angle})` }, svg);
    const link = el("line", { class: "m-link", x1: 0, y1: 0, x2: 1, y2: 0, "vector-effect": "non-scaling-stroke" }, arm);
    const pulse = el("circle", { class: "m-pulse-dot", r: 2.6 }, arm);
    const group = el("g", { class: "m-org" }, arm);
    const size = 5 + 9 * Math.sqrt(flows / max);
    el("circle", { class: "truth", r: size + 4.5 }, group);
    el("circle", { class: "body", r: size }, group);
    const label = el("text", { transform: `rotate(${-angle})`, y: size + 14, "text-anchor": "middle" }, group);
    label.textContent = String(cid + 1);
    const title = el("title", {}, group);
    return { link, pulse, group, title, cid };
  });
  const server = el("g", { class: "m-server" }, svg);
  el("rect", { x: C - 27, y: C - 27, width: 54, height: 54, rx: 10 }, server);
  el("text", { x: C, y: C + 3.5, "text-anchor": "middle" }, server).textContent = "SERVER";
  map.caption = el("text", { class: "m-caption", x: C, y: 590, "text-anchor": "middle" }, svg);
  placeAll(sizes.map(() => 1), 3);
}

function place(node, q) {
  const r = radius(q);
  node.group.style.transform = `translateX(${r}px)`;
  node.link.style.transform = `scaleX(${r})`;
  node.pulse.style.setProperty("--r", `${r}px`);
}

function placeAll(qs, qThreshold) {
  qs.forEach((q, i) => place(map.nodes[i], q));
  const r = radius(qThreshold);
  map.threshold.style.r = `${r}px`;
  map.thresholdLabel.setAttribute("x", String(C + (r + 6) * Math.cos(map.labelAngle)));
  map.thresholdLabel.setAttribute("y", String(C + (r + 6) * Math.sin(map.labelAngle)));
}

function drawIdleMap(n) {
  if (map.nodes.length === n && $("map").classList.contains("idle")) return;
  $("map").setAttribute("class", "map idle");
  drawMap(Array.from({ length: n }, () => 1));
  map.caption.textContent = "";
}

function pulseAll() {
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  for (const node of map.nodes) {
    node.pulse.classList.remove("go");
    void node.pulse.getBoundingClientRect();
    node.pulse.classList.add("go");
  }
}

function updateMap(record) {
  const masked = current.params.privacy === "secure";
  const svg = $("map");
  svg.classList.toggle("masked", masked);
  svg.classList.remove("idle");
  pulseAll();
  if (masked) {
    placeAll(record.clients.map(() => 1), 3);
    map.caption.textContent = "SECURE AGGREGATION · THE SERVER SEES ONLY THE SUM";
    for (const node of map.nodes) {
      node.group.classList.remove("flagged");
      node.title.textContent = `${orgName(node.cid)} · update masked`;
    }
    return;
  }
  // Same rule as the server (eval/metrics.py): flag beyond median + 3 scaled MADs.
  const scores = record.clients.map((c) => c.outlier_score);
  const med = median(scores) || 1e-12;
  const mad = 1.4826 * median(scores.map((s) => Math.abs(s - med)));
  const threshold = med + 3 * Math.max(mad, 1e-12);
  placeAll(scores.map((s) => s / med), threshold / med);
  map.caption.textContent = "";
  record.clients.forEach((c, i) => {
    const node = map.nodes[i];
    node.group.classList.toggle("flagged", c.flagged);
    node.title.textContent = `${orgName(c.cid)} · ${(c.outlier_score / med).toFixed(1)}× typical distance · ${c.flagged ? "flagged" : "accepted"}`;
  });
}

$("reveal").addEventListener("change", () => $("map").classList.toggle("reveal", $("reveal").checked));
$("map").classList.toggle("reveal", $("reveal").checked);

// ── Charts ─────────────────────────────────────────────────────────────────────────────────
const attackLine = {
  id: "attackLine",
  afterDatasetsDraw(chart) {
    if (!comparison.attackStart) return;
    const x = chart.scales.x.getPixelForValue(comparison.attackStart - 0.5);
    const { top, bottom } = chart.chartArea;
    const ctx = chart.ctx;
    ctx.save();
    ctx.strokeStyle = css("--critical");
    ctx.globalAlpha = 0.55;
    ctx.setLineDash([3, 4]);
    ctx.beginPath();
    ctx.moveTo(x, top);
    ctx.lineTo(x, bottom);
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.globalAlpha = 1;
    ctx.fillStyle = css("--critical");
    ctx.font = `500 10px ${css("--mono")}`;
    ctx.textAlign = "left";
    ctx.fillText("ATTACK", x + 4, top + 10);
    ctx.restore();
  },
};

function makeChart(canvasId) {
  return new Chart($(canvasId), {
    type: "line",
    data: { datasets: [] },
    options: {
      animation: false,
      maintainAspectRatio: false,
      parsing: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        x: { type: "linear", min: 1, max: 30, ticks: { precision: 0, maxTicksLimit: 7 } },
        y: { min: 0, max: 1, ticks: { stepSize: 0.25, callback: (v) => `${Math.round(v * 100)}%` } },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            title: (items) => `Round ${items[0].parsed.x}`,
            label: (item) => ` ${item.dataset.label}: ${pct(item.parsed.y)}`,
          },
        },
      },
      elements: { line: { borderWidth: 2, tension: 0, borderCapStyle: "round", borderJoinStyle: "round" } },
    },
    plugins: [attackLine],
  });
}

const charts = Object.fromEntries(METRICS.map(([metric, id]) => [metric, makeChart(id)]));

function theme(chart) {
  const font = { family: css("--mono"), size: 10.5 };
  for (const axis of Object.values(chart.options.scales)) {
    axis.grid = { color: css("--rule-soft"), drawTicks: false };
    axis.border = { display: false };
    axis.ticks.color = css("--muted");
    axis.ticks.font = font;
    axis.ticks.padding = 6;
  }
  chart.options.scales.x.grid.display = false;
  const tip = chart.options.plugins.tooltip;
  tip.backgroundColor = css("--ink");
  tip.titleColor = css("--surface");
  tip.bodyColor = css("--surface");
  tip.titleFont = { family: css("--mono"), size: 11 };
  tip.bodyFont = { family: css("--sans"), size: 12 };
  tip.padding = 10;
  tip.boxPadding = 4;
}

function dataset(agg, metric, records) {
  const color = css(`--agg-${agg}`);
  return {
    label: AGG_LABELS[agg],
    data: records.filter((r) => r[metric] !== null && r[metric] !== undefined).map((r) => ({ x: r.round, y: r[metric] })),
    borderColor: color,
    backgroundColor: color,
    pointBackgroundColor: color,
    pointBorderColor: css("--surface"),
    pointBorderWidth: 2,
    pointRadius: (ctx) => (ctx.dataIndex === ctx.dataset.data.length - 1 ? 4 : 0),
    pointHoverRadius: 5,
  };
}

function redraw() {
  const present = AGGS.map(([k]) => k).filter((agg) => comparison.runs[agg]?.length);
  $("chart-backdoor").hidden = !comparison.backdoor;
  document.querySelector(".charts").classList.toggle("four", comparison.backdoor);
  for (const [metric] of METRICS) {
    const chart = charts[metric];
    theme(chart);
    chart.data.datasets = present.map((agg) => dataset(agg, metric, comparison.runs[agg]));
    chart.options.scales.x.max = comparison.rounds;
    chart.update("none");
  }
  $("compare-bar").hidden = present.length === 0;
  const chips = $("compare-chips");
  chips.replaceChildren();
  for (const agg of present) {
    const chip = document.createElement("span");
    chip.className = "chip";
    chip.innerHTML = `<span class="swatch" data-agg="${agg}"></span>`;
    chip.append(document.createTextNode(AGG_LABELS[agg]));
    chips.append(chip);
  }
}

$("clear").addEventListener("click", () => {
  comparison = { ...comparison, signature: null, runs: {} };
  if (current && socket) comparison.runs[current.params.aggregator] = current.records;
  redraw();
});

// ── Readout, tables and status ─────────────────────────────────────────────────────────────
function describe(p) {
  const data = p.partition === "iid" ? "data spread evenly" : "uneven (non-IID) data";
  const privacy = { none: "", dp: " · DP noise on honest updates", secure: " · secure aggregation" }[p.privacy];
  const who = `${p.n_malicious} compromised`;
  const attack =
    p.attack === "none"
      ? "<strong>no attack</strong>"
      : p.attack === "backdoor"
        ? `<strong>backdoor</strong> by ${who} from round ${p.attack_start_round} (TCP + DNS + FIN trigger)`
        : `<strong>label-flip poisoning</strong> by ${who}${p.boost > 1 ? `, updates boosted ${p.boost}×` : ", normal-sized updates"}, from round ${p.attack_start_round}`;
  return `${p.n_clients} organizations, ${data} · ${attack} · defended by <strong>${AGG_LABELS[p.aggregator]}</strong>${privacy}.`;
}

function setPill(kind, text) {
  $("pill").className = `pill ${kind || ""}`.trim();
  $("pill-text").textContent = text;
}

function setVerdict(kind, icon, text) {
  $("verdict").className = `verdict ${kind || ""}`.trim();
  $("verdict").querySelector(".verdict-icon").textContent = icon;
  $("verdict-text").textContent = text;
}

function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function buildOrgTable(info) {
  const body = $("orgs").querySelector("tbody");
  body.replaceChildren();
  const secure = current.params.privacy === "secure";
  $("orgs-note").textContent = secure
    ? "Secure aggregation is on: the server receives only the masked sum, so it can't inspect or flag any one update."
    : "The server sees each organization's update, never its traffic.";
  const malicious = new Set(info.malicious);
  info.client_class_counts.forEach((counts, cid) => {
    const total = counts.reduce((a, b) => a + b, 0);
    const top = counts.indexOf(Math.max(...counts));
    const tr = document.createElement("tr");
    const barCell = document.createElement("td");
    barCell.className = "bar-cell";
    if (secure) {
      barCell.textContent = "masked";
      barCell.classList.add("muted");
    } else {
      const bar = document.createElement("div");
      bar.className = "bar";
      barCell.append(bar);
    }
    const truth = document.createElement("td");
    truth.innerHTML = `<span class="tag ${malicious.has(cid) ? "tag-attacker" : "tag-honest"}"></span>`;
    truth.firstChild.textContent = malicious.has(cid) ? "Attacker" : "Honest";
    tr.append(
      cell(orgName(cid)),
      cell(total.toLocaleString(), "num"),
      cell(`${info.classes[top]} · ${Math.round((100 * counts[top]) / total)}%`),
      barCell,
      cell(secure ? "masked" : "–", secure ? "muted" : "num"),
      cell(secure ? "masked" : "–", secure ? "muted" : ""),
      truth,
    );
    body.append(tr);
  });
}

function updateOrgTable(record) {
  if (current.params.privacy === "secure") return;
  const rows = $("orgs").querySelectorAll("tbody tr");
  const maxNorm = Math.max(...record.clients.map((c) => c.update_norm)) || 1;
  const med = median(record.clients.map((c) => c.outlier_score)) || 1e-12;
  record.clients.forEach((c, i) => {
    const cells = rows[i].children;
    rows[i].classList.toggle("is-flagged", c.flagged);
    cells[3].firstChild.style.width = `${(100 * c.update_norm) / maxNorm}%`;
    cells[3].title = `update norm ${c.update_norm.toFixed(3)}`;
    cells[4].textContent = `${(c.outlier_score / med).toFixed(1)}×`;
    cells[5].replaceChildren();
    const tag = document.createElement("span");
    tag.className = `tag ${c.flagged ? "tag-flagged" : "tag-ok"}`;
    tag.textContent = c.flagged ? "⚠ Flagged" : "Accepted";
    cells[5].append(tag);
  });
}

function addRoundRow(record) {
  const flagged = record.clients.filter((c) => c.flagged).map((c) => orgName(c.cid));
  const tr = document.createElement("tr");
  tr.append(
    cell(String(record.round), "num"),
    cell(pct(record.detection_rate), "num"),
    cell(pct(record.false_alarm_rate), "num"),
    cell(pct(record.accuracy), "num"),
    cell(pct(record.backdoor_success), "num"),
    cell(current.params.privacy === "secure" ? "masked" : flagged.join(", ") || "–"),
  );
  $("round-log").querySelector("tbody").prepend(tr);
}

function onRound(record) {
  current.records.push(record);
  redraw();
  const total = current.params.rounds;
  $("r-now").textContent = String(record.round);
  $("r-of").textContent = `/ ${total}`;
  $("r-bar").style.width = `${(100 * record.round) / total}%`;
  $("m-detected").textContent = pct(record.detection_rate);
  $("m-false").textContent = pct(record.false_alarm_rate);
  $("m-acc").textContent = pct(record.accuracy);
  $("m-backdoor").textContent = pct(record.backdoor_success);
  updateMap(record);
  updateOrgTable(record);
  addRoundRow(record);
  setPill("running", `Round ${record.round} of ${total}`);

  if (current.params.privacy === "secure") {
    const note = record.attack_active ? " The attack is running, and the server can't see it." : "";
    return setVerdict(null, "·", `Updates are masked: the server sees only their sum.${note}`);
  }
  const flagged = record.clients.filter((c) => c.flagged).map((c) => orgName(c.cid));
  const attackers = current.malicious.length;
  if (flagged.length) {
    setVerdict("critical", "!", `The server flagged ${flagged.join(", ")} as outliers this round.`);
  } else if (record.attack_active && attackers) {
    setVerdict("critical", "!", `Nothing looks unusual to the server — yet ${attackers} attacker${attackers === 1 ? " is" : "s are"} active.`);
  } else {
    setVerdict("good", "✓", "No update looks unusual this round.");
  }
}

// ── Running a scenario ─────────────────────────────────────────────────────────────────────
function setRunning(running) {
  $("stop").disabled = !running;
  $("run").disabled = running || Boolean(problems(params()));
  $("run").textContent = running ? "Running…" : "Run scenario";
}

function signature(p) {
  const { aggregator, ...rest } = p;
  if (rest.attack === "none") delete rest.attack_start_round;
  return JSON.stringify(rest);
}

function start() {
  if (socket) socket.close();
  const p = params();
  if (problems(p)) return;
  const sig = signature(p);
  if (sig !== comparison.signature) {
    comparison = {
      signature: sig,
      attackStart: p.attack === "none" ? null : p.attack_start_round,
      rounds: p.rounds,
      backdoor: p.attack === "backdoor",
      runs: {},
    };
  }
  comparison.runs[p.aggregator] = [];
  current = { params: p, records: comparison.runs[p.aggregator], malicious: [] };
  redraw();

  $("scenario").innerHTML = describe(p);
  for (const id of ["m-detected", "m-false", "m-acc", "m-backdoor"]) $(id).textContent = "–";
  $("metric-backdoor").hidden = p.attack !== "backdoor";
  $("r-now").textContent = "0";
  $("r-of").textContent = `/ ${p.rounds}`;
  $("r-bar").style.width = "0";
  $("round-log").querySelector("tbody").replaceChildren();
  setPill("running", "Starting…");
  setVerdict(null, "·", `Starting ${AGG_LABELS[p.aggregator]}…`);

  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/run`);
  socket = ws;
  setRunning(true);
  let received = false;
  let finished = false;
  ws.onopen = () => ws.send(JSON.stringify(p));
  ws.onmessage = (event) => {
    if (socket !== ws) return;
    received = true;
    const msg = JSON.parse(event.data);
    if (msg.type === "start") {
      current.malicious = msg.malicious;
      $("map").setAttribute("class", "map");
      $("map").classList.toggle("reveal", $("reveal").checked);
      drawMap(msg.client_class_counts.map((counts) => counts.reduce((a, b) => a + b, 0)));
      map.nodes.forEach((node, i) => node.group.classList.toggle("attacker", msg.malicious.includes(i)));
      buildOrgTable(msg);
      if (msg.malicious.length) {
        $("scenario").innerHTML = `${describe(p)} The attackers are ${msg.malicious.map(orgName).join(", ")} — the server doesn't know that.`;
      }
    } else if (msg.type === "round") {
      onRound(msg.record);
    } else if (msg.type === "done") {
      finished = true;
      setPill("done", `Done · ${p.rounds} rounds`);
    } else if (msg.type === "error") {
      finished = true;
      setPill("error", "Run failed");
      setVerdict("critical", "!", msg.message);
    }
  };
  ws.onclose = async () => {
    if (socket !== ws) return;
    socket = null;
    setRunning(false);
    if (finished) return;
    if (!received && (await signedOut())) return;
    if (!received) {
      setPill("error", "Couldn't connect");
      setVerdict("critical", "!", "The server didn't accept the run. Reload the page and try again.");
    } else if (current.records.length < p.rounds) {
      setPill(null, `Stopped at round ${current.records.length}`);
    }
  };
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  start();
});
$("stop").addEventListener("click", () => {
  if (socket) socket.close();
});
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", redraw);

buildAggregators();
sync();
redraw();
loadSession().then(loadPresets);
