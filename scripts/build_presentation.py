"""Build the presentation deck: fourteen slides, built around one argument.

    python scripts/build_presentation.py

Separate from build_deck.py, which renders the full 24-slide documentation deck. This one is the
thing you actually present from: one idea per slide, a single line of argument, and the figures
that carry it. Output is a self-contained HTML file with the images embedded, so it works offline.
"""

import base64
import html
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIGURES = ROOT / "results" / "figures"
OUT = ROOT / "docs" / "presentation.html"

TEAM = "Shivang Tanwar · Aaryan Masson · Akashita · Abhishek Shukla · Abhishek Mishra"


def fig(name: str, alt: str, width: str = "100%") -> str:
    path = FIGURES / name
    if not path.exists():
        return f'<p class="missing">figure missing: {html.escape(name)}</p>'
    data = base64.b64encode(path.read_bytes()).decode()
    return (
        f'<figure class="fig" style="--w:{width}">'
        f'<img src="data:image/png;base64,{data}" alt="{html.escape(alt)}"></figure>'
    )


def stat(label: str, value: float, note: str, tone: str = "") -> str:
    """The signature readout: a labelled bar whose length is the value."""
    cls = f"stat {tone}".strip()
    return (
        f'<div class="{cls}">'
        f'<span class="stat-label">{html.escape(label)}</span>'
        f'<span class="stat-track"><span class="stat-fill" style="--v:{value}"></span></span>'
        f'<span class="stat-value">{value:.0%}</span>'
        f'<span class="stat-note">{html.escape(note)}</span>'
        f"</div>"
    )


SLIDES: list[str] = []


def slide(eyebrow: str, title: str, body: str, note: str = "", cls: str = "") -> None:
    number = len(SLIDES) + 1
    aside = f'<p class="takeaway">{note}</p>' if note else ""
    SLIDES.append(f"""
<section class="slide {cls}" id="s{number}" aria-label="Slide {number}">
  <header class="eyebrow">
    <span class="eyebrow-tag">{html.escape(eyebrow)}</span>
    <span class="eyebrow-mark">FTISP</span>
  </header>
  <h2 class="headline">{title}</h2>
  <div class="body">{body}</div>
  {aside}
</section>""")


# ── 1 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "SAD · FINAL YEAR PROJECT",
    "Federated Threat Intelligence<br>Sharing Platform",
    f"""<p class="lede">Ten organizations train one intrusion-detection model without sharing their
    network traffic. We then attacked that federation the way a real adversary would — and measured
    which defenses hold.</p>
    <p class="team">{html.escape(TEAM)}</p>
    <p class="live">Live: <span class="mono">sad.shivang.me</span></p>""",
    cls="title-slide",
)

# ── 2 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "01 · THE PROBLEM",
    "Everyone benefits from sharing.<br>Nobody can.",
    """<div class="two-col">
      <div>
        <p>An attack seen by one organization is a warning for every other. But raw network
        traffic exposes internal topology, users and customers — so organizations stay isolated
        and everyone's detector is worse.</p>
        <p><strong>Federated learning breaks the deadlock:</strong> the data stays home, and only
        model updates travel.</p>
      </div>
      <div class="diagram" role="img" aria-label="Three organizations each holding private data send only model updates to one shared model.">
        <div class="diagram-orgs">
          <div class="org"><span class="org-bar"></span>Org 1<small>private data</small></div>
          <div class="org"><span class="org-bar"></span>Org 2<small>private data</small></div>
          <div class="org"><span class="org-bar"></span>Org 3<small>private data</small></div>
        </div>
        <div class="diagram-arrows"><span>↓</span><span>↓</span><span>↓</span></div>
        <div class="diagram-model">one shared detector<small>only updates cross the boundary</small></div>
      </div>
    </div>""",
    note="Which creates two new problems: a participant can corrupt the shared model, and the "
    "updates themselves leak information about the data that produced them.",
)

# ── 3 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "02 · HOW IT WORKS",
    "One round, four steps",
    """<ol class="steps">
      <li><span class="step-n">1</span><div><strong>Broadcast</strong><br>The server sends the
      current global model to all ten organizations.</div></li>
      <li><span class="step-n">2</span><div><strong>Train locally</strong><br>Each organization
      trains it further on its own data. That data never leaves.</div></li>
      <li><span class="step-n">3</span><div><strong>Return the update</strong><br>Each sends back
      only the change it made — never the data.</div></li>
      <li><span class="step-n">4</span><div><strong>Aggregate</strong><br>The server combines the
      ten updates into a new model, tests it, and repeats.</div></li>
    </ol>
    <p class="mono-line">UNSW-NB15 · 257,000 real network flows · 10 classes · 30 rounds ·
    CPU only</p>""",
    note="The data never moves. The updates do — and that is the attack surface.",
)

# ── 4 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "03 · ATTACK",
    "Three compromised organizations take detection from 94% to 7%",
    fig("attack_timeline.png", "Detection rate, false alarms and accuracy per round. Poisoning "
        "begins at round 10; FedAvg collapses while the robust rules hold."),
    note="Plain averaging is unbounded — one large update drags it arbitrarily far. "
    "FedAvg's breakdown point is zero: a single attacker suffices. (Means over five seeds; the "
    "run shown is seed 42.)",
)

# ── 5 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "04 · DEFENSE",
    "Robust aggregation holds — and fails exactly where theory predicts",
    """<div class="split">
      <div class="split-fig">""" + fig("fraction_sweep.png",
        "Attacks detected as the number of malicious organizations grows from zero to four.") + """</div>
      <div class="split-side">
        <div class="rule-row"><span class="rule-name">FedAvg</span>
          <span class="rule-when">1 attacker</span></div>
        <div class="rule-row"><span class="rule-name">Median</span>
          <span class="rule-when">half the organizations</span></div>
        <div class="rule-row"><span class="rule-name">Trimmed mean</span>
          <span class="rule-when">30% trimming</span></div>
        <div class="rule-row"><span class="rule-name">Krum / Multi-Krum</span>
          <span class="rule-when">n ≥ 2f + 3</span></div>
        <p class="side-note">Measured failure points match the theory in every case.</p>
      </div>
    </div>""",
    note="Every robust rule held under attack — and not one of them ever flagged an honest "
    "organization, across 147 honest updates.",
)

# ── 6 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "05 · THE FINDING",
    "A defense that passes one test<br>can fail the next",
    fig("backdoor.png", "Under the backdoor, accuracy and detection stay at clean levels while the "
        "trigger success rate rises to 99.8% under FedAvg."),
    note="Under FedAvg, accuracy and detection are indistinguishable from a clean run — while "
    "99.3% of trigger-bearing attacks pass through. Median and trimmed mean, which fully stopped "
    "the poisoning, still admit 38–44% on average over five seeds. Outlier filtering looks for "
    "updates that are far away; a backdoor's update is mostly honest.",
)

# ── 7 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "06 · PRIVACY",
    "The curious server can reconstruct a record — just not ours",
    """<div class="split">
      <div class="split-fig">""" + fig("dlg.png",
        "Distance to the true record, in units of the typical spacing between records. Zero is "
        "exact recovery; one is no better than an unrelated record.") + """</div>
      <div class="split-side">
        <div class="mini-stat"><span class="mini-value">0.21</span>
          <span class="mini-label">one record's gradient<br>effectively recovered</span></div>
        <div class="mini-stat"><span class="mini-value">1.7</span>
          <span class="mini-label">a mini-batch of 32<br>nothing recovered</span></div>
        <div class="mini-stat"><span class="mini-value">0.51</span>
          <span class="mini-label">membership inference AUC<br>indistinguishable from guessing</span></div>
      </div>
    </div>""",
    note="Both privacy attacks need a gradient belonging to one record. A federated client "
    "averages over many local steps before anything leaves — and an average has no single preimage.",
)

# ── 8 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "07 · THE TENSION",
    "You cannot have both",
    """<div class="versus">
      <div class="versus-col">
        <h3>Robust mode</h3>
        <ul>
          <li>The server sees <strong>each update</strong></li>
          <li>Median · trimmed mean · Krum · Multi-Krum</li>
          <li class="yes">Stops poisoning</li>
          <li class="no">A curious server can still inspect</li>
        </ul>
      </div>
      <div class="versus-mid" aria-hidden="true"></div>
      <div class="versus-col">
        <h3>Private mode</h3>
        <ul>
          <li>The server sees <strong>only the sum</strong></li>
          <li>FedAvg only</li>
          <li class="no">Cannot stop poisoning</li>
          <li class="yes">No individual update is visible</li>
        </ul>
      </div>
    </div>
    <p class="mono-line">Secure aggregation hides the very updates robust aggregation needs.</p>""",
    note="A known open problem (So et al., IEEE JSAC 2021). We run two explicit modes and measure "
    "the trade-off rather than claiming a system that has both.",
)

# ── 9 ─────────────────────────────────────────────────────────────────────────────────────────
slide(
    "08 · SINCE THE MID-TERM · RIGOUR",
    "One seed was hiding the spread",
    fig("defenses_over_seeds.png", "Every defense over five seeds: each dot is one seed, the black "
        "tick is the mean. Backdoor success, detection under poisoning, and clean accuracy."),
    note="247 runs over five seeds. The conclusions hold — FedAvg still breaks with one attacker, "
    "trimmed mean still falls off its cliff at four. But seed 42 was the worst case for the backdoor: "
    "Multi-Krum's 11.8% is <strong>4.8% ± 5.5%</strong> on average.",
)

# ── 10 ────────────────────────────────────────────────────────────────────────────────────────
slide(
    "09 · SINCE THE MID-TERM · THE BACKDOOR",
    "Five more defenses. None beats Multi-Krum —<br>and we can say why",
    """<div class="split">
      <div class="split-fig">""" + fig("backdoor_defenses_timeline.png",
        "Backdoor success per round, mean over five seeds. Multi-Krum stays flat; feature clipping "
        "and median slow the backdoor; FedAvg and FoolsGold let it in within five rounds.") + """</div>
      <div class="split-side">
        <div class="rule-row"><span class="rule-name">FLAME</span>
          <span class="rule-when">honest non-IID updates never cluster</span></div>
        <div class="rule-row"><span class="rule-name">FoolsGold</span>
          <span class="rule-when">everyone shares the learning direction</span></div>
        <div class="rule-row"><span class="rule-name">Collusion filter</span>
          <span class="rule-when">similar data looks like collusion</span></div>
        <div class="rule-row"><span class="rule-name">Feature clipping</span>
          <span class="rule-when">lone attacker: 61% → 9%, free</span></div>
        <p class="side-note">Designed from measuring the attack: a trigger lives in a few input features.</p>
      </div>
    </div>""",
    note="Multi-Krum remains the defense to deploy. Feature clipping is the one new defense that "
    "beats FedAvg on every seed at zero accuracy cost — it stops a lone attacker and rate-limits "
    "coordinated ones.",
)

# ── 11 ────────────────────────────────────────────────────────────────────────────────────────
slide(
    "10 · SINCE THE MID-TERM · PRIVACY, FORMALLY",
    "Our differential privacy was worth ε ≈ 1,759",
    """<div class="split">
      <div class="split-fig">""" + fig("dp_epsilon.png",
        "Per-sample DP-SGD: accuracy and membership-inference leakage against the privacy budget ε.") + """</div>
      <div class="split-side">
        <div class="mini-stat"><span class="mini-value">504+</span>
          <span class="mini-label">ε of the mid-term's DP<br>no meaningful guarantee</span></div>
        <div class="mini-stat"><span class="mini-value">ε = 1</span>
          <span class="mini-label">per-sample DP-SGD<br>at 70.1% accuracy (77.5% without)</span></div>
        <div class="mini-stat"><span class="mini-value">10⁻¹³</span>
          <span class="mini-label">agreement with Google's<br>dp_accounting library</span></div>
      </div>
    </div>""",
    note="(ε at the dashboard's σ = 0.2 over 30 rounds.) The mid-term's privacy results stand as measurements — the attack was at chance. Now there "
    "is also a guarantee: a Rényi-DP accountant, and a record-level bound that costs 7 points.",
)

# ── 12 ────────────────────────────────────────────────────────────────────────────────────────
slide(
    "11 · SINCE THE MID-TERM · A NETWORKED FEDERATION",
    "Eleven processes, mutual TLS —<br>the same model to the last bit",
    """<div class="future">
      <div class="future-item">
        <span class="future-n">Δθ = 0</span>
        <h3>Identical to the simulation</h3>
        <p>Ten organizations as separate processes, each holding only its own data. The networked
        model matches the in-process one exactly — so every result here holds on the wire.</p>
      </div>
      <div class="future-item">
        <span class="future-n">3 layers</span>
        <h3>Identity, enforced</h3>
        <p>TLS refuses foreign certificates; a name mismatch is refused; every update must carry an
        Ed25519 signature over its round. Tampered and replayed updates are rejected live.</p>
      </div>
      <div class="future-item">
        <span class="future-n">1 dropout</span>
        <h3>A limitation, exhibited</h3>
        <p>Lose one organization under secure aggregation and the masks cannot cancel: the round
        fails loudly, the model is untouched, and the survivors re-key.</p>
      </div>
    </div>""",
)

# ── 13 ────────────────────────────────────────────────────────────────────────────────────────
slide(
    "12 · WHAT REMAINS",
    "The tension is still open",
    """<div class="future">
      <div class="future-item">
        <span class="future-n">01</span>
        <h3>Byzantine-robust secure aggregation</h3>
        <p>Can a server stop poisoning without seeing updates? A per-feature norm bound is the kind
        of property a zero-knowledge proof could attest.</p>
      </div>
      <div class="future-item">
        <span class="future-n">02</span>
        <h3>Dropout recovery</h3>
        <p>The federation now detects a lost client; Shamir-shared mask seeds would let it recover,
        then separate physical hosts.</p>
      </div>
      <div class="future-item">
        <span class="future-n">03</span>
        <h3>Adaptive attackers</h3>
        <p>Every defense was measured against an attacker that does not know it. The honest next
        test is one that does.</p>
      </div>
    </div>""",
)

# ── 14 ────────────────────────────────────────────────────────────────────────────────────────
slide(
    "13 · CONCLUSION",
    "Federated learning relocates the security problem.<br>It does not remove it.",
    """<ul class="closing">
      <li>The data stops moving. <strong>The updates move</strong> — and they are both an attack
      surface and a leakage channel.</li>
      <li>Plain averaging has a breakdown point of zero. Three attackers took detection from
      94% to <strong>7%</strong>, averaged over five seeds.</li>
      <li>A defense validated against one attack is <strong>not</strong> validated against the
      threat model.</li>
      <li>Optimising for privacy silently weakens robustness, unless the conflict is confronted.</li>
      <li>Since the mid-term: every claim re-tested over five seeds, the privacy <strong>formally
      accounted</strong>, and the federation run as <strong>separate processes over mutual
      TLS</strong>.</li>
    </ul>
    <p class="live closing-live">Live demo · <span class="mono">sad.shivang.me</span></p>""",
    cls="closing-slide",
)


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FTISP — Federated Threat Intelligence Sharing Platform</title>
<style>
/* ── tokens ─────────────────────────────────────────────────────────────────────────────── */
:root {
  --paper:      #f6f7f9;
  --surface:    #ffffff;
  --ink:        #0d1117;
  --ink-2:      #495366;
  --muted:      #8b95a5;
  --rule:       #dde2ea;
  --rule-soft:  #eceff4;
  --signal:     #2a78d6;
  --critical:   #c0392b;
  --good:       #1b7f5a;

  --agg-fedavg: #2a78d6;
  --agg-median: #eb6834;
  --agg-trimmed_mean: #1baf7a;
  --agg-krum:   #eda100;
  --agg-multi_krum: #d55181;

  --sans:  "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  --display: "Inter Display", "Inter", system-ui, -apple-system, "Segoe UI", sans-serif;
  --mono:  "Noto Sans Mono", ui-monospace, "SF Mono", Menlo, Consolas, monospace;

  --pad: clamp(28px, 4.6vw, 76px);
}

* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; }
body {
  background: var(--paper);
  color: var(--ink);
  font-family: var(--sans);
  font-size: 17px;
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}

/* ── slide frame ────────────────────────────────────────────────────────────────────────── */
.slide {
  display: none;
  min-height: 100dvh;
  padding: var(--pad);
  padding-bottom: calc(var(--pad) * 0.7);
  flex-direction: column;
  max-width: 1560px;
  margin: 0 auto;
  gap: clamp(14px, 1.7vh, 26px);
}
.slide.active { display: flex; }

/* ── eyebrow: instrument-style label row ────────────────────────────────────────────────── */
.eyebrow {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  border-bottom: 1px solid var(--rule);
  padding-bottom: 10px;
  flex: 0 0 auto;
}
.eyebrow-tag, .eyebrow-mark {
  font-family: var(--mono);
  font-size: clamp(11px, 0.85vw, 13px);
  letter-spacing: 0.15em;
  text-transform: uppercase;
  color: var(--ink-2);
  font-weight: 500;
}
.eyebrow-mark { color: var(--signal); letter-spacing: 0.2em; }

/* ── headline ───────────────────────────────────────────────────────────────────────────── */
.headline {
  font-family: var(--display);
  font-weight: 600;
  font-size: clamp(28px, 3.5vw, 54px);
  line-height: 1.1;
  letter-spacing: -0.022em;
  margin: 0;
  flex: 0 0 auto;
  text-wrap: balance;
  max-width: 22ch;
}
.title-slide .headline { font-size: clamp(34px, 4.6vw, 70px); max-width: 18ch; }
.closing-slide .headline { max-width: 26ch; }

/* ── body ───────────────────────────────────────────────────────────────────────────────── */
/* The body fills the slide and centres its content, so the takeaway always sits at the
   bottom and leftover space is distributed above and below the visual rather than pooling. */
.body { flex: 1 1 auto; display: flex; flex-direction: column; justify-content: center; gap: clamp(12px, 1.8vh, 26px); min-height: 0; }
p { margin: 0; max-width: 68ch; }
.lede { font-size: clamp(17px, 1.5vw, 24px); color: var(--ink-2); max-width: 46ch; line-height: 1.45; }
.title-slide .body { justify-content: center; }
.title-slide .headline { max-width: 20ch; }
strong { font-weight: 600; }
.mono { font-family: var(--mono); font-size: 0.94em; }
.mono-line {
  font-family: var(--mono); font-size: clamp(11px, 0.9vw, 13.5px);
  color: var(--ink-2); letter-spacing: 0.06em; text-transform: uppercase;
  padding-top: 16px; border-top: 1px solid var(--rule-soft);
}
.team { font-size: clamp(13px, 1vw, 16px); color: var(--ink-2); margin-top: clamp(10px, 2vh, 24px); }
.live { font-family: var(--mono); font-size: clamp(11px, 0.9vw, 14px); color: var(--muted); }

/* ── takeaway line ──────────────────────────────────────────────────────────────────────── */
.takeaway {
  flex: 0 0 auto;
  font-size: clamp(14px, 1.12vw, 18px);
  line-height: 1.5;
  color: var(--ink-2);
  border-left: 3px solid var(--signal);
  padding-left: 16px;
  max-width: 82ch;
  text-wrap: pretty;
}

/* ── figures ────────────────────────────────────────────────────────────────────────────── */
.fig { margin: 0; flex: 0 1 auto; display: flex; align-items: center; justify-content: center; min-height: 0; }
.fig img {
  max-width: 100%; max-height: min(58vh, 100%);
  width: var(--w, 100%);
  object-fit: contain;
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: 10px;
  padding: 10px;
}
.missing { color: var(--critical); font-family: var(--mono); font-size: 13px; }

/* ── two-column + diagram (slide 2) ─────────────────────────────────────────────────────── */
.two-col { display: grid; grid-template-columns: 1.1fr 0.9fr; gap: clamp(24px, 4vw, 64px); align-items: center; }
.diagram { max-width: 460px; justify-self: end; width: 100%; }
.two-col p + p { margin-top: 14px; }
.diagram {
  display: flex; flex-direction: column; gap: 10px;
  background: var(--surface); border: 1px solid var(--rule); border-radius: 12px; padding: 22px;
}
.diagram-orgs { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; }
.org {
  font-family: var(--mono); font-size: 12px; letter-spacing: 0.06em;
  border: 1px solid var(--rule); border-radius: 8px; padding: 12px 10px;
  display: flex; flex-direction: column; gap: 6px; color: var(--ink-2);
}
.org small { color: var(--muted); font-size: 10px; letter-spacing: 0.04em; }
.org-bar { height: 3px; background: var(--signal); border-radius: 2px; opacity: 0.55; }
.diagram-arrows { display: grid; grid-template-columns: repeat(3, 1fr); text-align: center; color: var(--muted); font-size: 15px; }
.diagram-model {
  background: var(--ink); color: #fff; border-radius: 8px; padding: 14px;
  font-weight: 600; font-size: 14px; display: flex; flex-direction: column; gap: 4px;
}
.diagram-model small { font-family: var(--mono); font-size: 10px; letter-spacing: 0.08em; color: #9fb0c8; font-weight: 400; text-transform: uppercase; }

/* ── steps (slide 3) ────────────────────────────────────────────────────────────────────── */
.steps { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(4, 1fr); gap: clamp(12px, 1.6vw, 26px); }
.steps li { display: flex; gap: 12px; align-items: flex-start; border-top: 2px solid var(--ink); padding-top: 12px; }
.step-n { font-family: var(--mono); font-size: 12px; color: var(--signal); font-weight: 600; padding-top: 2px; }
.steps div { font-size: clamp(13px, 1vw, 15.5px); color: var(--ink-2); line-height: 1.45; }
.steps strong { display: block; color: var(--ink); font-size: clamp(14px, 1.1vw, 17px); margin-bottom: 4px; }

/* ── split layout (slides 5, 7) ─────────────────────────────────────────────────────────── */
.split { display: grid; grid-template-columns: 1.35fr 1fr; gap: clamp(20px, 3vw, 52px); align-items: center; flex: 1 1 auto; min-height: 0; }
.split-fig { min-height: 0; display: flex; align-items: center; }
.split-fig .fig img { max-height: min(52vh, 100%); }
.split-side { display: flex; flex-direction: column; gap: 12px; }

/* ── rule rows (slide 5) ────────────────────────────────────────────────────────────────── */
.rule-row { display: flex; justify-content: space-between; gap: 16px; align-items: baseline; padding: 10px 0; border-bottom: 1px solid var(--rule-soft); }
.rule-name { font-weight: 600; font-size: clamp(14px, 1.05vw, 16px); }
.rule-when { font-family: var(--mono); font-size: clamp(11px, 0.85vw, 13px); color: var(--muted); text-align: right; }
.side-note { font-size: clamp(13px, 1vw, 15px); color: var(--ink-2); margin-top: 6px; }

/* ── mini stats (slide 7) ───────────────────────────────────────────────────────────────── */
.mini-stat { display: grid; grid-template-columns: auto 1fr; gap: 6px 16px; align-items: baseline; padding-bottom: 12px; border-bottom: 1px solid var(--rule-soft); }
.mini-value { font-family: var(--display); font-weight: 600; font-size: clamp(30px, 3vw, 46px); letter-spacing: -0.03em; line-height: 1; }
.mini-label { font-size: clamp(12px, 0.95vw, 14.5px); color: var(--ink-2); line-height: 1.35; }

/* ── versus (slide 8) ───────────────────────────────────────────────────────────────────── */
.versus { display: grid; grid-template-columns: 1fr auto 1fr; gap: clamp(16px, 2.4vw, 40px); align-items: center; }
.versus-mid { width: 1px; align-self: stretch; background: var(--rule); }
.versus-col h3 { font-family: var(--display); font-size: clamp(17px, 1.5vw, 24px); margin: 0 0 14px; font-weight: 600; }
.versus-col ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 11px; }
.versus-col li { font-size: clamp(13px, 1.05vw, 16px); color: var(--ink-2); padding-left: 22px; position: relative; line-height: 1.4; }
.versus-col li::before { content: "·"; position: absolute; left: 6px; color: var(--muted); }
.versus-col li.yes::before { content: "✓"; color: var(--good); font-weight: 700; }
.versus-col li.no::before  { content: "✕"; color: var(--critical); font-weight: 700; }

/* ── future scope (slide 9) ─────────────────────────────────────────────────────────────── */
.future { display: grid; grid-template-columns: repeat(3, 1fr); gap: clamp(16px, 2.4vw, 36px); }
.future-item { border-top: 2px solid var(--ink); padding-top: 14px; display: flex; flex-direction: column; gap: 8px; }
.future-n { font-family: var(--mono); font-size: 12px; color: var(--signal); letter-spacing: 0.1em; }
.future-item h3 { font-family: var(--display); font-size: clamp(15px, 1.25vw, 19px); margin: 0; font-weight: 600; line-height: 1.25; }
.future-item p { font-size: clamp(13px, 1vw, 15px); color: var(--ink-2); line-height: 1.45; }

/* ── closing (slide 10) ─────────────────────────────────────────────────────────────────── */
.closing { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: clamp(10px, 1.6vh, 18px); max-width: 88ch; }
.closing li { font-size: clamp(14px, 1.25vw, 19px); color: var(--ink-2); padding-left: 26px; position: relative; line-height: 1.45; }
.closing li::before { content: ""; position: absolute; left: 0; top: 0.62em; width: 12px; height: 2px; background: var(--signal); }
.closing-live { padding-top: 18px; border-top: 1px solid var(--rule-soft); }

/* ── chrome ─────────────────────────────────────────────────────────────────────────────── */
.chrome {
  position: fixed; bottom: 14px; right: 20px; display: flex; gap: 14px; align-items: center;
  font-family: var(--mono); font-size: 11px; letter-spacing: 0.1em; color: var(--muted);
  background: color-mix(in srgb, var(--paper) 88%, transparent);
  padding: 4px 10px; border-radius: 6px;
}
.progress { position: fixed; bottom: 0; left: 0; height: 2px; background: var(--signal); transition: width 180ms ease; }
.hint { font-size: 10px; opacity: 0.7; }

:focus-visible { outline: 2px solid var(--signal); outline-offset: 3px; border-radius: 3px; }

@media (prefers-reduced-motion: reduce) { .progress { transition: none; } }

@media (max-width: 1000px) {
  .two-col, .split { grid-template-columns: 1fr; }
  .steps, .future { grid-template-columns: repeat(2, 1fr); }
  .versus { grid-template-columns: 1fr; }
  .versus-mid { display: none; }
  .slide { min-height: auto; }
}

@media print {
  body { background: #fff; }
  .slide { display: flex !important; min-height: auto; page-break-after: always; padding: 34px; }
  .chrome, .progress { display: none; }
  .headline { font-size: 30px; }
  .fig img { max-height: 320px; }
}
</style>
</head>
<body>
__SLIDES__
<div class="progress" id="progress"></div>
<div class="chrome"><span id="counter"></span><span class="hint">← → · F fullscreen</span></div>
<script>
const slides = [...document.querySelectorAll(".slide")];
let i = Math.min(Math.max((Number(location.hash.slice(1)) || 1) - 1, 0), slides.length - 1);

function show(n) {
  i = Math.max(0, Math.min(n, slides.length - 1));
  slides.forEach((s, k) => s.classList.toggle("active", k === i));
  document.getElementById("counter").textContent = (i + 1) + " / " + slides.length;
  document.getElementById("progress").style.width = ((i + 1) / slides.length * 100) + "%";
  history.replaceState(null, "", "#" + (i + 1));
}

addEventListener("keydown", (e) => {
  const forward = ["ArrowRight", "ArrowDown", " ", "PageDown", "Enter", "n"];
  const back = ["ArrowLeft", "ArrowUp", "PageUp", "Backspace", "p"];
  if (forward.includes(e.key)) { e.preventDefault(); show(i + 1); }
  else if (back.includes(e.key)) { e.preventDefault(); show(i - 1); }
  else if (e.key === "Home") show(0);
  else if (e.key === "End") show(slides.length - 1);
  else if (e.key === "f" || e.key === "F") {
    document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen?.();
  }
});

// Click left third to go back, anywhere else forward.
addEventListener("click", (e) => show(e.clientX < innerWidth * 0.18 ? i - 1 : i + 1));

show(i);
</script>
</body>
</html>
"""

OUT.write_text(TEMPLATE.replace("__SLIDES__", "\n".join(SLIDES)))
print(f"wrote {OUT.relative_to(ROOT)} — {len(SLIDES)} slides, {OUT.stat().st_size / 1024:.0f} KB")
