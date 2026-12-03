"use strict";

const AGGREGATORS = ["fedavg", "median", "trimmed_mean", "krum", "multi_krum"];
const AGG_LABELS = { fedavg: "FedAvg", median: "Median", trimmed_mean: "Trimmed mean", krum: "Krum", multi_krum: "Multi-Krum" };
const PRESET_LABELS = {
  baseline_iid: "No attack · IID data",
  baseline_noniid: "No attack · non-IID data",
  poison_fedavg: "Poisoning vs FedAvg",
  poison_median: "Poisoning vs Median",
  poison_trimmed_mean: "Poisoning vs Trimmed mean",
  poison_krum: "Poisoning vs Krum",
  poison_stealthy_fedavg: "Stealthy poisoning vs FedAvg",
  poison_fedavg_kick: "Poisoning vs FedAvg + auto-kick",
  backdoor_fedavg: "Backdoor vs FedAvg",
  backdoor_fedavg_defended: "Backdoor vs FedAvg + collusion check + auto-kick",
  poison_secure: "Poisoning vs secure aggregation",
  poison_secure_pairs: "Poisoning vs secure pairs",
};
// Both secure modes hide every individual update from the server.
const isSecure = (privacy) => privacy === "secure" || privacy === "secure_pairs";
const METRICS = [
  ["detection_rate", "c-detected"],
  ["false_alarm_rate", "c-false"],
  ["accuracy", "c-acc"],
];

const root = document.querySelector(".viz-root");
const form = document.getElementById("controls");
const $ = (id) => document.getElementById(id);
const css = (name) => getComputedStyle(root).getPropertyValue(name).trim();
const pct = (v) => `${(v * 100).toFixed(1)}%`;
const org = (cid) => `Org ${cid + 1}`;
// One line per aggregator and defense combination; defended runs are dashed.
const DEFENSES = ["", "kick", "check", "check+kick", "pairs"];
const DEFENSE_LABELS = {
  kick: "auto-kick", check: "collusion check", "check+kick": "collusion check + auto-kick", pairs: "secure pairs",
};
const DEFENSE_DASH = { "": [], kick: [6, 4], check: [2, 3], "check+kick": [10, 3, 2, 3], pairs: [6, 4] };
const defense = (p) =>
  p.privacy === "secure_pairs"
    ? "pairs"
    : [p.collusion_filter ? "check" : "", p.quarantine_after > 0 ? "kick" : ""].filter(Boolean).join("+");
const runKey = (p) => (defense(p) ? `${p.aggregator}|${defense(p)}` : p.aggregator);
const RUN_KEYS = AGGREGATORS.flatMap((agg) => DEFENSES.map((d) => (d ? `${agg}|${d}` : agg)));

let socket = null;
// Lines on the charts are only comparable when everything but the aggregator is equal.
let comparison = { signature: null, attackStart: null, rounds: 30, runs: {} };
let current = null;

const attackLine = {
  id: "attackLine",
  afterDatasetsDraw(chart) {
    if (!comparison.attackStart) return;
    const x = chart.scales.x.getPixelForValue(comparison.attackStart - 0.5);
    const { top, bottom } = chart.chartArea;
    const ctx = chart.ctx;
    ctx.save();
    ctx.strokeStyle = css("--muted");
    ctx.fillStyle = css("--muted");
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.moveTo(x, top);
    ctx.lineTo(x, bottom);
    ctx.stroke();
    ctx.font = "11px system-ui, sans-serif";
    ctx.textAlign = "right";
    ctx.fillText("poisoning starts", x - 4, bottom - 6);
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
        x: { type: "linear", min: 1, max: 30, ticks: { precision: 0 }, title: { display: true, text: "Round" } },
        y: { min: 0, max: 1, ticks: { stepSize: 0.25, callback: (v) => `${Math.round(v * 100)}%` } },
      },
      plugins: {
        legend: { display: false, position: "top", align: "start", labels: { boxWidth: 14, boxHeight: 2 } },
        tooltip: {
          callbacks: {
            title: (items) => `Round ${items[0].parsed.x}`,
            label: (item) => `${item.dataset.label}: ${pct(item.parsed.y)}`,
          },
        },
      },
      elements: { line: { borderWidth: 2, tension: 0, borderCapStyle: "round", borderJoinStyle: "round" } },
    },
    plugins: [attackLine],
  });
}

const charts = Object.fromEntries(METRICS.map(([metric, id]) => [metric, makeChart(id)]));

function applyTheme(chart) {
  const { x, y } = chart.options.scales;
  for (const axis of [x, y]) {
    axis.grid = { color: css("--grid"), drawTicks: false };
    axis.border = { color: css("--axis") };
    axis.ticks.color = css("--muted");
    axis.ticks.padding = 6;
  }
  x.grid.display = false;
  x.title.color = css("--text-secondary");
  chart.options.plugins.legend.labels.color = css("--text-secondary");
}

function dataset(key, metric, records) {
  const [agg, def = ""] = key.split("|");
  const color = css(`--agg-${agg}`);
  return {
    label: def ? `${AGG_LABELS[agg]} + ${DEFENSE_LABELS[def]}` : AGG_LABELS[agg],
    borderDash: DEFENSE_DASH[def],
    data: records.map((r) => ({ x: r.round, y: r[metric] })),
    borderColor: color,
    backgroundColor: color,
    pointBackgroundColor: color,
    pointBorderColor: css("--surface-1"),
    pointBorderWidth: 2,
    pointRadius: (ctx) => (ctx.dataIndex === ctx.dataset.data.length - 1 ? 4 : 0),
    pointHoverRadius: 5,
  };
}

function redraw() {
  const present = RUN_KEYS.filter((key) => comparison.runs[key]?.length);
  for (const [metric] of METRICS) {
    const chart = charts[metric];
    applyTheme(chart);
    chart.data.datasets = present.map((key) => dataset(key, metric, comparison.runs[key]));
    chart.options.scales.x.max = comparison.rounds;
    chart.options.plugins.legend.display = present.length >= 2;
    chart.update("none");
  }
}

function params() {
  // Read fields directly: FormData silently drops disabled inputs.
  const get = (name) => form.elements.namedItem(name).value;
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
    quarantine_after: isSecure(get("privacy")) ? 0 : Number(get("quarantine_after")),
    collusion_filter: !isSecure(get("privacy")) && get("collusion_filter") === "true",
  };
}

function signature(p) {
  // Aggregator and auto-kick are what a comparison varies; everything else must match.
  const { aggregator, quarantine_after, collusion_filter, ...rest } = p;
  // Secure pairs are compared against plain secure aggregation, on the same chart.
  rest.privacy = p.privacy === "secure_pairs" ? "secure" : p.privacy;
  if (rest.attack === "none") delete rest.attack_start_round;
  return JSON.stringify(rest);
}

function describe(p) {
  const data = p.partition === "iid" ? "IID data" : "non-IID data (Dirichlet α 0.5)";
  const privacy =
    p.privacy === "dp"
      ? "DP noise on every honest update"
      : p.privacy === "secure"
        ? "secure aggregation (server sees only the sum)"
        : p.privacy === "secure_pairs"
        ? "secure pairs (server sees only averages of random pairs)"
        : "no privacy mechanism";
  const who = `${p.n_malicious} organization${p.n_malicious === 1 ? "" : "s"}`;
  const when = `from round ${p.attack_start_round}`;
  const attack =
    p.attack === "none"
      ? "no attack"
      : p.attack === "backdoor"
        ? `backdoor planted by ${who} (TCP + DNS + FIN trigger), ${when}`
        : `label-flip poisoning by ${who}` +
          `${p.boost > 1 ? `, updates boosted ${p.boost}×` : ", unboosted"}, ${when}`;
  const kick = p.quarantine_after > 0 ? ` · auto-kick after ${p.quarantine_after} flagged rounds in a row` : "";
  const check = p.collusion_filter ? " · collusion check" : "";
  return `${p.n_clients} organizations · ${data} · ${privacy} · ${attack}${check}${kick}`;
}

function setStatus(kind, text) {
  const el = $("status");
  el.classList.remove("good", "critical");
  if (kind) el.classList.add(kind);
  el.querySelector(".status-icon").textContent = kind === "critical" ? "⚠" : kind === "good" ? "✓" : "•";
  $("status-text").textContent = text;
}

function setRunning(running) {
  $("run").disabled = running;
  $("stop").disabled = !running;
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
  const secure = isSecure(current.params.privacy);
  $("privacy-note").hidden = !secure;
  if (current.params.privacy === "secure") {
    $("privacy-note").textContent =
      "Secure aggregation is on: the server receives only the masked sum, so it cannot inspect or flag any individual update.";
  } else if (secure) {
    $("privacy-note").textContent =
      "Secure pairs: every round the organizations are shuffled into random pairs, and the server receives only each pair's masked average. " +
      "A pair holding a cheater looks odd; a cheater is in an odd pair every round, an honest organization only when unlucky. " +
      "Suspicion is the average oddness of an organization's recent pairs, and the clear outlier is kicked out (at most 3).";
  }
  const malicious = new Set(info.malicious);
  info.client_class_counts.forEach((counts, cid) => {
    const total = counts.reduce((a, b) => a + b, 0);
    const top = counts.indexOf(Math.max(...counts));
    const tr = document.createElement("tr");
    const barCell = document.createElement("td");
    barCell.className = "bar-cell";
    if (secure) {
      barCell.textContent = "masked";
      barCell.style.color = "var(--muted)";
    } else {
      const bar = document.createElement("div");
      bar.className = "bar";
      bar.style.width = "0";
      barCell.append(bar);
    }
    tr.append(
      cell(org(cid)),
      cell(total.toLocaleString(), "num"),
      cell(`${info.classes[top]} ${Math.round((100 * counts[top]) / total)}%`),
      barCell,
      cell(current.params.privacy === "secure" ? "masked" : "–", current.params.privacy === "secure" ? "" : "num"),
      cell(secure ? "masked" : "–"),
      cell(malicious.has(cid) ? "Attacker" : "honest", malicious.has(cid) ? "truth-attacker" : ""),
    );
    body.append(tr);
  });
}

function updatePairTable(record) {
  const rows = $("orgs").querySelectorAll("tbody tr");
  record.clients.forEach((c, i) => {
    const cells = rows[i].children;
    const kicked = c.kicked_in !== null && c.kicked_in !== undefined;
    rows[i].classList.toggle("kicked", kicked);
    cells[4].textContent = c.suspicion === null ? "–" : `suspicion ${c.suspicion.toFixed(1)}`;
    if (kicked) {
      cells[5].textContent = `⛔ Kicked out (round ${c.kicked_in})`;
      cells[5].className = "verdict-kicked";
    } else if (c.group) {
      const partners = c.group.filter((g) => g !== c.cid).map(org).join(" + ");
      cells[5].textContent = c.group_odd ? `⚠ Odd pair with ${partners}` : `pair with ${partners}`;
      cells[5].className = c.group_odd ? "verdict-flagged" : "";
    }
  });
}

function updateOrgTable(record) {
  if (current.params.privacy === "secure") return;
  if (current.params.privacy === "secure_pairs") return updatePairTable(record);
  const rows = $("orgs").querySelectorAll("tbody tr");
  const maxNorm = Math.max(...record.clients.map((c) => c.update_norm ?? 0));
  record.clients.forEach((c, i) => {
    const cells = rows[i].children;
    const kicked = c.kicked_in !== null && c.kicked_in !== undefined;
    rows[i].classList.toggle("kicked", kicked);
    if (kicked && c.update_norm === null) {
      // Kicked out in an earlier round: it sent nothing this round.
      cells[3].firstChild.style.width = "0";
      cells[3].title = "no update: kicked out";
      cells[4].textContent = "–";
    } else {
      cells[3].firstChild.style.width = `${(100 * c.update_norm) / maxNorm}%`;
      cells[3].title = `update norm ${c.update_norm.toFixed(3)}`;
      cells[4].textContent = c.outlier_score.toFixed(3);
    }
    if (kicked) {
      cells[5].textContent = `⛔ Kicked out (round ${c.kicked_in})`;
      cells[5].className = "verdict-kicked";
    } else if (c.twin_of !== null && c.twin_of !== undefined) {
      cells[5].textContent = `⚠ Too similar to ${org(c.twin_of)}${c.left_out ? " · left out" : ""}`;
      cells[5].className = "verdict-flagged";
    } else if (c.flagged) {
      cells[5].textContent = c.flag_streak > 1 ? `⚠ Flagged (${c.flag_streak} in a row)` : "⚠ Flagged";
      cells[5].className = "verdict-flagged";
    } else {
      cells[5].textContent = "accepted";
      cells[5].className = "";
    }
  });
}

function oddPairs(record) {
  const seen = new Set();
  for (const c of record.clients) if (c.group_odd) seen.add(c.group.map(org).join(" + "));
  return [...seen];
}

function addRoundRow(record) {
  // Under secure aggregation the server never sees who is an outlier; show what it does see.
  const privacy = current.params.privacy;
  const flagged =
    privacy === "secure" ? ["masked"] : privacy === "secure_pairs" ? oddPairs(record).map((p) => `(${p})`)
    : record.clients.filter((c) => c.flagged).map((c) => org(c.cid));
  const tr = document.createElement("tr");
  tr.append(
    cell(String(record.round), "num"),
    cell(pct(record.detection_rate), "num"),
    cell(pct(record.false_alarm_rate), "num"),
    cell(pct(record.accuracy), "num"),
    cell(flagged.join(", ") || "–"),
    cell(record.newly_kicked.map(org).join(", ") || "–"),
  );
  $("rounds").querySelector("tbody").append(tr);
}

function onRound(record) {
  current.records.push(record);
  redraw();
  $("t-round").textContent = `${record.round} / ${current.params.rounds}`;
  $("t-detected").textContent = pct(record.detection_rate);
  $("t-false").textContent = pct(record.false_alarm_rate);
  $("t-acc").textContent = pct(record.accuracy);
  const showBackdoor = current.params.attack === "backdoor";
  $("tile-backdoor").hidden = !showBackdoor;
  if (showBackdoor) {
    $("t-backdoor").textContent =
      record.backdoor_success === null ? "–" : pct(record.backdoor_success);
  }
  updateOrgTable(record);
  addRoundRow(record);
  const kicked = record.clients.filter((c) => c.kicked_in !== null && c.kicked_in !== undefined);
  $("tile-kicked").hidden = current.params.quarantine_after === 0 && current.params.privacy !== "secure_pairs";
  $("t-kicked").textContent = kicked.length ? kicked.map((c) => c.cid + 1).join(", ") : "none";
  $("t-kicked").title = kicked.length ? `Organizations ${kicked.map((c) => c.cid + 1).join(", ")}` : "";
  const flagged = record.clients.filter((c) => c.flagged).map((c) => org(c.cid));
  const twins = record.clients.filter((c) => c.left_out).map((c) => org(c.cid));
  if (record.newly_kicked.length) {
    setStatus(
      "critical",
      `Kicked out ${record.newly_kicked.map(org).join(", ")} ` +
        (current.params.privacy === "secure_pairs"
          ? "for being in odd pairs round after round"
          : `after ${current.params.quarantine_after} flagged rounds in a row`),
    );
  } else if (current.params.privacy === "secure_pairs") {
    const odd = oddPairs(record);
    if (odd.length) setStatus("critical", `Odd ${odd.length === 1 ? "pair" : "pairs"}: ${odd.join(", ")}, left out`);
    else setStatus("good", "All pairs look normal");
  } else if (current.params.privacy === "secure") {
    setStatus(null, "Server sees only the masked total: nothing to inspect");
  } else if (twins.length) {
    setStatus("critical", `Left out ${twins.join(", ")}: updates suspiciously similar to each other`);
  } else if (flagged.length) setStatus("critical", `Server flagged ${flagged.join(", ")} as anomalous`);
  else setStatus("good", "No anomalous updates seen by the server");
}

let intelBundle = null;

function showIntel(msg) {
  intelBundle = msg.stix;
  $("intel").hidden = false;
  const liars =
    msg.kicked_ignored.length
      ? `Kicked-out ${msg.kicked_ignored.length === 1 ? "organization" : "organizations"} ${msg.kicked_ignored.map(org).join(", ")} ignored. `
      : "";
  const lying = msg.liars_included
    ? `${msg.liars_included} lying ${msg.liars_included === 1 ? "organization" : "organizations"} sent fake intel that made it into the merge. `
    : "No fake intel reached the merge. ";
  $("intel-summary").textContent =
    `${msg.submitters} organizations shared ${msg.indicators.length} warning signs. ${liars}${lying}` +
    `Together the rules catch ${pct(msg.attacks_caught)} of attacks with ${pct(msg.false_alarm)} false alarms ` +
    `(a plain average of the same reports: ${pct(msg.mean_merge.false_alarm)} false alarms).`;
  const body = $("intel-table").querySelector("tbody");
  body.replaceChildren();
  for (const ind of msg.indicators) {
    const tr = document.createElement("tr");
    tr.append(
      cell(ind.attack),
      cell(ind.rule),
      cell(String(ind.reporters), "num"),
      cell(ind.coverage === null ? "–" : pct(ind.coverage), "num"),
      cell(pct(ind.false_alarm), "num"),
    );
    body.append(tr);
  }
}

function start() {
  if (socket) socket.close();
  const p = params();
  const sig = signature(p);
  if (sig !== comparison.signature) {
    comparison = {
      signature: sig,
      attackStart: p.attack === "none" ? null : p.attack_start_round,
      rounds: p.rounds,
      runs: {},
    };
  }
  comparison.runs[runKey(p)] = [];
  current = { params: p, records: comparison.runs[runKey(p)] };
  redraw();

  $("scenario").textContent = describe(p);
  for (const id of ["t-round", "t-detected", "t-false", "t-acc", "t-backdoor", "t-kicked"]) $(id).textContent = "–";
  $("tile-kicked").hidden = p.quarantine_after === 0 && p.privacy !== "secure_pairs";
  $("tile-backdoor").hidden = p.attack !== "backdoor";
  $("rounds").querySelector("tbody").replaceChildren();
  $("intel").hidden = true;
  intelBundle = null;
  setStatus(null, `Starting ${AGG_LABELS[p.aggregator]}${defense(p) ? ` + ${DEFENSE_LABELS[defense(p)]}` : ""} run…`);
  setRunning(true);

  const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws/run`);
  socket = ws;
  ws.onopen = () => ws.send(JSON.stringify(p));
  ws.onmessage = (event) => {
    if (socket !== ws) return;
    const msg = JSON.parse(event.data);
    if (msg.type === "start") {
      buildOrgTable(msg);
      if (msg.malicious.length) {
        $("scenario").textContent =
          `${describe(p)} · attackers: ${msg.malicious.map(org).join(", ")} (unknown to the server)`;
      }
    } else if (msg.type === "round") {
      onRound(msg.record);
    } else if (msg.type === "intel") {
      showIntel(msg);
    } else if (msg.type === "error") {
      setStatus("critical", msg.message);
    }
  };
  ws.onclose = () => {
    if (socket === ws) {
      socket = null;
      setRunning(false);
    }
  };
}

async function loadPresets() {
  const presets = await (await fetch("/api/presets")).json();
  const select = $("preset");
  for (const name of Object.keys(PRESET_LABELS)) {
    if (!presets[name]) continue;
    const option = document.createElement("option");
    option.value = name;
    option.textContent = PRESET_LABELS[name];
    select.append(option);
  }
  select.addEventListener("change", () => {
    const preset = presets[select.value];
    if (!preset) return;
    for (const [key, value] of Object.entries(preset)) {
      const field = form.elements.namedItem(key);
      if (field) field.value = String(value);
    }
    syncAttackFields();
  });
}

function syncAttackFields() {
  const off = form.elements.namedItem("attack").value === "none";
  for (const name of ["n_malicious", "boost", "attack_start_round"]) form.elements.namedItem(name).disabled = off;
  // Secure aggregation hides every individual update, so there is nothing to flag or kick.
  const secure = isSecure(form.elements.namedItem("privacy").value);
  form.elements.namedItem("quarantine_after").disabled = secure;
  form.elements.namedItem("collusion_filter").disabled = secure;
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  start();
});
form.addEventListener("input", (event) => {
  if (event.target.id !== "preset") $("preset").value = "";
  syncAttackFields();
});
$("stop").addEventListener("click", () => {
  if (socket) socket.close();
  setStatus(null, "Stopped");
});
$("intel-download").addEventListener("click", () => {
  if (!intelBundle) return;
  const url = URL.createObjectURL(new Blob([JSON.stringify(intelBundle, null, 2)], { type: "application/json" }));
  const a = Object.assign(document.createElement("a"), { href: url, download: "ftisp-intel.stix.json" });
  a.click();
  URL.revokeObjectURL(url);
});
$("clear").addEventListener("click", () => {
  comparison = { signature: null, attackStart: null, rounds: comparison.rounds, runs: {} };
  redraw();
});
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", redraw);

syncAttackFields();
redraw();
loadPresets();
