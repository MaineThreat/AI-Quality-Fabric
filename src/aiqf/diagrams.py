#!/usr/bin/env python3
"""Deterministic diagram generator: the architecture overview and one diagram per resolution pathway.

    aiqf render-diagrams            # writes docs/architecture.svg and docs/img/pathways/*.svg (CI checks drift)

Diagrams are generated from code (architecture) and from config/pathways.toml (pathways), so they cannot drift from
the configuration and need no network renderer. Every card is a <g data-card> group: e2e/visual_check.mjs renders
each SVG in a browser and fails if any text overflows its card.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from xml.sax.saxutils import escape

from aiqf.scenarios import ROOT

STYLE = """
  .t{font-size:22px;font-weight:700;fill:#10233f}.st{font-size:13px;fill:#4a5568}
  .h{font-size:12px;font-weight:700;fill:#10233f;letter-spacing:.06em}
  .hb{font-size:12px;font-weight:700;fill:#1e5aa8;letter-spacing:.05em}
  .ho{font-size:12px;font-weight:700;fill:#c0561b;letter-spacing:.05em}
  .hg{font-size:12px;font-weight:700;fill:#2e7d32;letter-spacing:.05em}
  .hp{font-size:12px;font-weight:700;fill:#6b3fa0;letter-spacing:.05em}
  .b{font-size:12.5px;font-weight:600;fill:#10233f}.s{font-size:11px;fill:#4a5568}
  .m{font-size:11px;fill:#4a5568;font-family:ui-monospace,Menlo,Consolas,monospace}
  .bw{font-size:12.5px;font-weight:700;fill:#ffffff}.sw{font-size:11px;fill:#dbe6f5}
  .panel{fill:#f3f6fb;stroke:#c9d5e6}.box{fill:#fff;stroke:#2a5a9a;stroke-width:1.3}
  .pill{fill:#fff;stroke:#9fb6d6}.ci{fill:#fdf1e9;stroke:#e6b48f}.cibox{fill:#fff;stroke:#c0561b;stroke-width:1.3}
  .gov{fill:#eef6ee;stroke:#a8cfa9}.exec{fill:#eef1fb;stroke:#8fa3d6}.xbox{fill:#fff;stroke:#1e3a8a;stroke-width:1.4}
  .commit{fill:#1e3a8a;stroke:#1e3a8a}.trust{fill:#f5effb;stroke:#c3a6e0}.tbox{fill:#fff;stroke:#6b3fa0;stroke-width:1.3}
  .flow{stroke:#1f3a5f;stroke-width:1.6;fill:none}.flowo{stroke:#c0561b;stroke-width:1.6;fill:none}
  .flowg{stroke:#2e7d32;stroke-width:1.6;fill:none;stroke-dasharray:5 4}.flowp{stroke:#6b3fa0;stroke-width:1.6;fill:none}
"""

MARKERS = "".join(
    f'<marker id="{i}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
    f'orient="auto-start-reverse"><path d="M0,0 L10,5 L0,10 z" fill="{c}"/></marker>'
    for i, c in (("a", "#1f3a5f"), ("o", "#c0561b"), ("g", "#2e7d32"), ("p", "#6b3fa0")))


class Svg:
    def __init__(self, w: int, h: int, title: str):
        self.w, self.h, self.out = w, h, []
        self.head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
                     "font-family=\"system-ui,-apple-system,'Segoe UI',Helvetica,Arial,sans-serif\">"
                     f"<title>{escape(title)}</title><defs>{MARKERS}<style>{STYLE}</style></defs>"
                     f'<rect width="{w}" height="{h}" fill="#ffffff"/>')

    def text(self, x, y, s, cls="s", anchor=None):
        a = f' text-anchor="{anchor}"' if anchor else ""
        self.out.append(f'<text class="{cls}" x="{x}" y="{y}"{a}>{escape(s)}</text>')

    def panel(self, x, y, w, h, cls, header=None, hcls="h"):
        """A panel; its header sits in a 34px band that no card may enter (checked by visual_check.mjs)."""
        hd = f'<text class="{hcls}" x="{x + 16}" y="{y + 22}">{escape(header)}</text>' if header else ""
        self.out.append(f'<g data-panel="{escape(header or "")}"><rect class="{cls}" x="{x}" y="{y}" width="{w}" '
                        f'height="{h}" rx="10"/>{hd}</g>')

    def card(self, x, y, w, h, title, lines=(), cls="box", tcls="b", lcls="s", lh=14, pad=12):
        """A card: everything inside one <g data-card>, so the visual check can test containment."""
        parts = [f'<g data-card="{escape(title)}"><rect class="{cls}" x="{x}" y="{y}" width="{w}" height="{h}" rx="8"/>']
        ty = y + pad + 11
        parts.append(f'<text class="{tcls}" x="{x + pad}" y="{ty}">{escape(title)}</text>')
        for i, ln in enumerate(lines):
            c = "m" if ln.startswith("`") else lcls
            parts.append(f'<text class="{c}" x="{x + pad}" y="{ty + 17 + i * lh}">{escape(ln.strip("`"))}</text>')
        parts.append("</g>")
        self.out.append("".join(parts))

    def line(self, pts, cls="flow", marker="a"):
        d = " ".join(f"{'M' if i == 0 else 'L'}{x},{y}" for i, (x, y) in enumerate(pts))
        self.out.append(f'<path class="{cls}" d="{d}" marker-end="url(#{marker})"/>')

    def render(self) -> str:
        return self.head + "\n" + "\n".join(self.out) + "\n</svg>\n"


def row(svg, x0, x1, y, h, cards, gap=10, **kw):
    w = (x1 - x0 - gap * (len(cards) - 1)) / len(cards)
    for i, (title, lines) in enumerate(cards):
        svg.card(round(x0 + i * (w + gap), 1), y, round(w, 1), h, title, lines, **kw)


# ---------------------------------------------------------------------------------------------- architecture
def architecture() -> str:
    s = Svg(1200, 1150, "Enterprise Data Intelligence and AI Quality Fabric - Release 0.1 reference architecture")
    s.text(28, 40, "Enterprise Data Intelligence & AI Quality Fabric", "t")
    s.text(28, 62, "Release 0.1 · governed execution foundation · healthcare quality · financial risk · supplier quality",
           "st")
    L, R = 20, 880  # main column; every panel: header band 34px, then cards
    s.panel(L, 80, R - L, 150, "panel", "ENTERPRISE DATA SOURCES · FEDERATED, NO WAREHOUSE CONSOLIDATION")
    row(s, 36, 864, 114, 80, [
        ("PostgreSQL (system of record)", ["`ops.hc_encounters", "`ops.fin_transactions", "`ops.mfg_supplier_lots"]),
        ("Object storage (MinIO / S3)", ["Parquet lake: predictions,", "evaluations, quality results,",
                                         "audit events, test results"]),
        ("Engineering evidence", ["JUnit reports from CI", "model cards + lineage hashes", "policy-as-code (TOML)"]),
    ], lh=14)
    s.text(36, 216, "Further connectors (Kafka, MongoDB, Elasticsearch, Iceberg) are design options - not configured "
                    "in Release 0.1.")

    s.panel(L, 244, R - L, 130, "panel", "TRINO · FEDERATED SQL (connect · query · join · aggregate)")
    row(s, 36, 864, 278, 40, [("Coordinator + worker", []), ("Catalogs: pg · lake · system", []),
                              ("Resource groups", [])], cls="pill", pad=10)
    row(s, 36, 864, 326, 40, [("TLS + password auth · default-deny rules", []),
                              ("Column masks · restricted attributes", [])], cls="pill", pad=10)

    s.panel(L, 388, R - L, 168, "panel", "QUALITY INTELLIGENCE · SQL WRITTEN ONCE, RUN ON TRINO OR DUCKDB")
    row(s, 36, 864, 422, 122, [
        ("Data quality", ["completeness · validity", "uniqueness · referential", "volume z-score anomalies",
                          "recurring-defect units"]),
        ("AI quality", ["AUC / Brier / fairness gate", "degradation: CI on labels", "shift (PSI) = investigate",
                        "group fairness, corrected CIs"]),
        ("Governance", ["RBAC + scope on every read", "segregation of duties", "hash-chained audit ledger",
                        "decision pathways (TOML)"]),
        ("Intelligence", ["federated outcome KPIs", "pathway per finding", "dated resolution roadmap",
                          "evidence packs"]),
    ], tcls="hb", lh=15)

    s.panel(L, 570, R - L, 172, "exec", "T=0 EXECUTION CONTROL · ONE ATOMIC UNIT PER DECISION", "hb")
    steps = [("Request", ["API key", "role · scope"]), ("Validate", ["certificate", "authority · policy",
                                                                     "admissibility"]),
             ("Act", ["score · approve", "decide"]), ("Fence", ["re-check policy,", "cert, credential"]),
             ("Sign receipt", ["Ed25519", "hash-chained"])]
    w, gap, x = 128, 12, 36
    for t, ls in steps:
        s.card(x, 604, w, 78, t, ls, cls="xbox")
        s.line([(x + w, 643), (x + w + gap, 643)])
        x += w + gap
    s.card(x, 604, 864 - x, 78, "COMMIT", ["action + receipt", "together, or neither"], cls="commit", tcls="bw",
           lcls="sw")
    s.text(36, 702, "One SQLite transaction across governance.db + receipts.db (rollback journal, synchronous=FULL).")
    s.text(36, 718, "Any change between check and commit → rollback + signed refusal receipt · evidence store down → 503, "
                    "nothing executes.")
    s.text(36, 734, "Idempotency-Key replay protection · models unpickled only after their bytes match a trusted, "
                    "unrevoked certificate.")

    s.panel(L, 756, R - L, 116, "panel", "SERVICES · DECISION INTELLIGENCE")
    row(s, 36, 864, 790, 72, [("Model API", ["/v1/*/predict", "T=0 gated"]),
                              ("Review console", ["approvals", "pathway decisions"]),
                              ("Resolution API", ["issues · roadmap", "executive brief"]),
                              ("Exec dashboard", ["keyed KPI view", "no public data"]),
                              ("Superset", ["TLS · masked", "least privilege"]),
                              ("Airflow", ["daily governed", "DAG"])], gap=8)

    s.panel(L, 886, R - L, 166, "trust", "TRUST DOMAINS · LEAST PRIVILEGE (start-up refuses unsafe permissions)", "hp")
    row(s, 36, 864, 920, 122, [
        ("secrets/trust", ["public anchors:", "cert key, keyring,", "revocations", "read-only to services"]),
        ("secrets/receipts", ["receipt signing key", "API only · 0640", "rotate · revoke-key"]),
        ("secrets/signing", ["certification key", "build / CI only", "never in a service"]),
        ("artifacts/models", ["operator-owned", "read-only mount", "verify, then load"]),
        ("state/", ["the only writable", "path: ledger +", "receipt store"]),
    ], cls="tbox", lh=15)
    for y0, y1 in ((230, 244), (374, 388), (556, 570), (742, 756)):
        s.line([(450, y0), (450, y1)])

    # right column
    X, W = 900, 280
    s.panel(X, 80, W, 470, "ci", "CI / CD · GITHUB ACTIONS", "ho")
    stages = [("1 · Lint + unit tests", ["ruff · pytest (API, SQL,", "gate, crypto, resilience)"]),
              ("2 · Security", ["bandit (triaged) · pip-audit", "route-inventory auth test"]),
              ("3 · Model release gate", ["train → evaluate → gate", "certify · policy lock · DDL"]),
              ("4 · Container + browser", ["non-root · read-only FS", "immutability · Playwright"]),
              ("5 · Trino: MinIO + SeaweedFS", ["TLS/auth · parity · Parquet", "masking · RBAC · groups"]),
              ("6 · Superset + Airflow", ["SQL Lab · masking holds", "DAG run · task outcomes"])]
    for i, (t, ls) in enumerate(stages):
        s.card(X + 14, 114 + i * 72, W - 28, 62, t, ls, cls="cibox")
    s.line([(X, 310), (R + 4, 310)], "flowo", "o")

    s.panel(X, 566, W, 162, "gov", "REGULATORY MAPPING", "hg")
    for i, ln in enumerate(["NIST AI RMF · ISO/IEC 42001", "EU AI Act Art. 12 / 14 (receipts)",
                            "Healthcare: clinical quality review", "Finance: SR 11-7 model risk",
                            "Manufacturing: ISO 9001 / IATF 16949", "engineering mapping, not legal advice"]):
        s.text(X + 16, 612 + i * 18, ln)
    s.line([(X, 650), (R + 4, 650)], "flowg", "g")  # receipts -> Art. 12 / 14 record-keeping

    s.panel(X, 744, W, 308, "panel", "RECOVERY · VERIFICATION")
    s.card(X + 14, 778, W - 28, 120, "Signed backup / restore", ["both stores at one instant",
                                                                 "verified vs INDEPENDENT anchor",
                                                                 "INV-1: revocations never undone",
                                                                 "the restore is itself receipted"], lh=15)
    s.card(X + 14, 910, W - 28, 128, "scripts/verify_receipts.py", ["stdlib + cryptography only",
                                                                    "no platform code imported", "detects edits, gaps,",
                                                                    "back-dating, untrusted keys"], lh=15)

    s.out.append('<rect x="20" y="1066" width="1160" height="40" rx="10" fill="#10233f"/>')
    s.text(600, 1091, "Authorized, admissible decisions only · every outcome receipted · security state never rolled back",
           "bw", "middle")
    lx = 340
    for cls, mk, label in (("flow", "a", "data and control flow"), ("flowo", "o", "CI/CD"),
                           ("flowg", "g", "governance mapping")):
        s.line([(lx, 1128), (lx + 40, 1128)], cls, mk)
        s.text(lx + 48, 1132, label)
        lx += 190
    return s.render()


# ---------------------------------------------------------------------------------------------- pathways
PHASE_COLOR = {"contain": "#c0561b", "correct": "#1e5aa8", "prevent": "#6b3fa0", "assure": "#2e7d32"}
TERMINAL = {"resolved": "✓ resolved", "accepted_risk": "accepted risk", "escalate": "↑ escalate to authority"}


def owner(st: dict) -> str:
    return "closure authority (by severity)" if st["owner"] == "@authority" else st["owner"]


def wrap(text: str, n: int) -> list[str]:
    out, cur = [], ""
    for word in text.split():
        if len(cur) + len(word) + (1 if cur else 0) > n:
            out.append(cur)
            cur = word
        else:
            cur = f"{cur} {word}" if cur else word
    return out + ([cur] if cur else [])


def pathway(key: str, pw: dict, phases: dict) -> str:
    stages = pw["stages"]
    colw, gap = 236, 22
    keys = {st["key"]: st["name"] for st in stages}
    titles = [wrap(st["name"], 28) for st in stages]
    stage_h = 30 + 15 * max(len(t) for t in titles) + 3 * 14

    def dest(o):
        nxt = o.get("next")
        return wrap(TERMINAL.get(nxt) or f"→ {keys.get(nxt, nxt)}", 31)

    opts = [[(wrap(o["label"], 33), dest(o)) for o in st["options"]] for st in stages]
    hopt = lambda lab, de: (len(lab) + len(de)) * 14 + 22  # noqa: E731
    hmax = max(sum(hopt(*o) for o in col) + 8 * (len(col) - 1) for col in opts)
    width = max(1000, 40 + len(stages) * colw + (len(stages) - 1) * gap)  # room for the subtitle on any font
    top = 108 + stage_h + 14
    height = top + hmax + 30
    s = Svg(width, height, f"Resolution pathway: {pw['title']} (generated from config/pathways.toml)")
    s.text(20, 34, pw["title"], "t")
    s.text(20, 56, f"Opened for: {pw['finding']}  ·  scenarios: {', '.join(pw['scenarios'])}", "st")
    for i, st in enumerate(stages):
        x = 20 + i * (colw + gap)
        col = PHASE_COLOR[st["phase"]]
        s.out.append(f'<rect x="{x}" y="76" width="{colw}" height="6" rx="3" fill="{col}"/>')
        s.text(x, 100, phases["labels"][st["phase"]].upper(), "h")
        parts = [f'<g data-card="{escape(st["key"])}"><rect class="box" x="{x}" y="108" width="{colw}" '
                 f'height="{stage_h}" rx="8"/>']
        for j, ln in enumerate(titles[i]):
            parts.append(f'<text class="b" x="{x + 12}" y="{108 + 23 + j * 15}">{escape(ln)}</text>')
        y0 = 108 + 23 + len(titles[i]) * 15 + 4
        for j, ln in enumerate([f"owner: {owner(st)}", f"target: {st['days']} day(s)", "decision required"]):
            parts.append(f'<text class="s" x="{x + 12}" y="{y0 + j * 14}">{escape(ln)}</text>')
        s.out.append("".join(parts) + "</g>")
        if i < len(stages) - 1:
            s.line([(x + colw, 108 + stage_h / 2), (x + colw + gap, 108 + stage_h / 2)])
        y = top
        for o, (lab, de) in zip(st["options"], opts[i], strict=True):
            h = hopt(lab, de)
            parts = [f'<g data-card="{escape(o["id"])}"><rect class="pill" x="{x}" y="{y}" width="{colw}" '
                     f'height="{h}" rx="7"/>']
            for j, ln in enumerate(lab):
                parts.append(f'<text class="s" x="{x + 10}" y="{y + 17 + j * 14}">{escape(ln)}</text>')
            for j, ln in enumerate(de):
                parts.append(f'<text class="b" x="{x + 10}" y="{y + 17 + (len(lab) + j) * 14}" '
                             f'style="font-size:11px;fill:{col}">{escape(ln)}</text>')
            s.out.append("".join(parts) + "</g>")
            y += h + 8
    return s.render()


def main(out_root: Path = ROOT) -> list[Path]:
    written = []
    arch = out_root / "docs" / "architecture.svg"
    arch.write_text(architecture())
    written.append(arch)
    cfg = tomllib.loads((ROOT / "config" / "pathways.toml").read_text())
    pdir = out_root / "docs" / "img" / "pathways"
    pdir.mkdir(parents=True, exist_ok=True)
    for key, pw in cfg["pathways"].items():
        p = pdir / f"{key}.svg"
        p.write_text(pathway(key, pw, cfg["phases"]))
        written.append(p)
    return written
