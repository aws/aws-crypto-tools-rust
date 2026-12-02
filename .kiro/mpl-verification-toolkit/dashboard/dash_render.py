"""Renderer: the self-contained four-tab verification dashboard HTML (MPL).

Reads only the status dict (never prose). Every value written into the page
goes through esc(). The tables are rendered here in Python; the page's own JS
only filters, expands, keeps the view in location.hash and renders the
Mermaid diagrams from the vendored, pinned copy inlined into the page.

Honesty rules for the MPL page:
- a target is shown at its own level; the ladder lists every level with its
  count, so the level "Proved in the shipped code" shows 0;
- every proof on this branch checks a hand-written model, and the page says so
  in the header;
- only `covers` links count toward a threat's level summary and coverage, and
  the page says in words that a covered threat is not shown to be handled and
  that the code is not shown to be safe;
- a threat with no `covers` link shows its register category with its reason;
- the word "verified" appears only inside a quoted Verus result line;
- a missing source shows "source missing".
"""
import hashlib
import html
import json
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
VENDOR_DIR = os.path.join(HERE, "vendor", "mermaid")
MERMAID_MARK = "<!-- mermaid"

VERUS_LEVELS = ("in_crate",)
EMPTY = "-"
STRIDE = [("S", "Spoofing"), ("T", "Tampering"), ("R", "Repudiation"),
          ("I", "Information disclosure"), ("D", "Denial of service"), ("E", "Elevation of privilege")]
OFFLINE_PATTERNS = [
    ("http://", re.compile(r"http://", re.I)),
    ("https://", re.compile(r"https://", re.I)),
    ("<script src", re.compile(r"<script\s[^>]*\bsrc\s*=|<script\s+src", re.I)),
    ("<link", re.compile(r"<link\b", re.I)),
    ("@import", re.compile(r"@import", re.I)),
    ("fetch(", re.compile(r"\bfetch\s*\(")),
    ("XMLHttpRequest", re.compile(r"XMLHttpRequest")),
    ("import(", re.compile(r"\bimport\s*\(")),
]


class RenderError(Exception):
    pass


def esc(value):
    # Quoted doc text can hold an em or en dash. The page text uses plain
    # characters (the status JSON keeps the quoted text as it is).
    text = "" if value is None else str(value)
    text = text.replace("\u2014", " - ").replace("\u2013", "-")
    return html.escape(text)


def dash(value):
    return EMPTY if value is None or value == "" else esc(value)


# ---------------------------------------------------------------- data embedding

def embed_json(status):
    """The status dict as text safe inside <script type="application/json">:
    '<', '>' and '&' are written as JSON unicode escapes (they only occur
    inside JSON strings, so the result is still valid JSON)."""
    text = json.dumps(status, ensure_ascii=False, sort_keys=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


# ---------------------------------------------------------------- Mermaid

def load_mermaid(vendor_dir=VENDOR_DIR):
    """(script text, licence text) of the vendored Mermaid, after checking its
    sha256 against VENDOR.md and that it cannot close the inline <script>."""
    js_path = os.path.join(vendor_dir, "mermaid.min.js")
    try:
        with open(os.path.join(vendor_dir, "VENDOR.md"), encoding="utf-8") as f:
            vendor_md = f.read()
        with open(js_path, "rb") as f:
            raw = f.read()
        with open(os.path.join(vendor_dir, "LICENSE"), encoding="utf-8") as f:
            licence = f.read()
    except OSError as e:
        raise RenderError(f"vendored Mermaid not readable: {e}") from e
    m = re.search(r"File sha256\s*\|\s*`([0-9a-f]{64})`", vendor_md)
    if not m:
        raise RenderError("VENDOR.md has no 'File sha256' row")
    actual = hashlib.sha256(raw).hexdigest()
    if actual != m.group(1):
        raise RenderError(f"{js_path}: sha256 {actual} differs from VENDOR.md {m.group(1)}")
    js = raw.decode("utf-8")
    if "</script" in js.lower():
        raise RenderError(f"{js_path} contains '</script' and cannot be inlined")
    version = re.search(r"\|\s*Version\s*\|\s*([^|\s]+)", vendor_md)
    return js, licence, (version.group(1) if version else "unknown"), actual


def strip_mermaid_block(page):
    """The page without the licence comment and the Mermaid <script> after it."""
    i = page.find(MERMAID_MARK)
    if i < 0:
        return page
    j = page.find("</script>", i)
    return page[:i] + (page[j + len("</script>"):] if j >= 0 else "")


def offline_violations(page):
    """Patterns that would make the page reach the network, found outside the
    vendored Mermaid block and its licence comment."""
    rest = strip_mermaid_block(page)
    return [name for name, rx in OFFLINE_PATTERNS if rx.search(rest)]


# ---------------------------------------------------------------- levels

def level_label(status, level):
    label = (status.get("levels") or {}).get(level, level or "unknown")
    return re.sub(r"^\d+\s+", "", str(label))


def level_number(status, level):
    m = re.match(r"^(\d+)\s", str((status.get("levels") or {}).get(level, "")))
    return m.group(1) if m else "?"


def level_color(status, level):
    return (status.get("level_colors") or {}).get(level, "#777")


def level_meaning(status, level):
    return (status.get("level_meanings") or {}).get(level, "")


def chip(status, level, label=None, title=None):
    """One colour-coded chip for one part. Only the level `in_crate` (Verus on the
    shipped code) gets the green colour, because the colours come from the ladder."""
    text = level_label(status, level)
    prefix = f"({esc(label)}) " if label else ""
    tip = title or f"level {level_number(status, level)}: {level}"
    cls = "chip verus" if level in VERUS_LEVELS else "chip"
    return (f'<span class="{cls}" style="background:{esc(level_color(status, level))}" '
            f'title="{esc(tip)}">{prefix}{esc(text)}</span>')


def part_chips(status, parts):
    return " ".join(chip(status, p.get("level"), p.get("label")) for p in parts or []) or EMPTY


def ladder_order(status):
    return list((status.get("levels") or {}).keys())


PROOF_LEVELS = ("in_crate", "model_proved", "model_partly")


def summary_levels(status, threat):
    """Ordered set of levels over the parts of `covers` links only."""
    seen = set()
    for ln in threat.get("links") or []:
        if (ln.get("relation") or "covers") != "covers":
            continue
        for p in ln.get("parts") or []:
            seen.add(p.get("level"))
    order = ladder_order(status)
    return sorted(seen, key=lambda lv: order.index(lv) if lv in order else len(order))


def outside_label(status):
    """"Outside the <library>", the library name from the profile (status `profile`)."""
    return ((status.get("threat_coverage") or {}).get("outside_label")
            or "Outside the " + (status.get("profile") or "library"))


def threat_coverage(status, threat):
    """covered / partly / none / outside_scope, from the status data (computed by
    the generator from the links and the target levels). Without it (a hand-made
    status), from the `covers` links only."""
    cov = threat.get("coverage")
    if cov in ("covered", "partly", "none", "outside_scope"):
        return cov
    parts = [p for ln in threat.get("links") or [] if (ln.get("relation") or "covers") == "covers"
             for p in ln.get("parts") or []]
    if not parts:
        return "none"
    have = [p.get("level") in PROOF_LEVELS for p in parts]
    return "covered" if all(have) else "partly" if any(have) else "none"


# Why a threat with no `covers` link has no target (register `no_target_category`).
# Only `gap` is a real gap; it is the most prominent (red badge).
CATEGORY_LABELS = {
    "gap": "No verification target",
    "by_design": "By design",
    "trusted_dependency": "Trusted to crypto and dependencies",
    "not_provable": "No target (not provable by Verus)",
    "not_applicable": "Not applicable",
}
# Coverage labels for a threat that has `covers` links. None says the threat is handled.
COVERAGE_LABELS = {
    "covered": "Covered by a model proof",
    "partly": "Partly covered",
    "no_proof": "Linked target has no proof yet",
}
COVERAGE_CLASS = {"covered": "cov-ok", "partly": "cov-part", "no_proof": "cov-none"}
GROUPS = ("covered", "partly", "no_proof", "gap", "by_design", "trusted_dependency", "not_provable",
          "not_applicable", "outside_scope")


def coverage_group(status, threat):
    """One of GROUPS. A `none` threat with `covers` links is `no_proof`; a `none`
    threat without a link has its category, and a missing or unknown category is
    shown as a gap (the generator fails the run on it)."""
    cov = threat_coverage(status, threat)
    if cov in ("covered", "partly", "outside_scope"):
        return cov
    group = threat.get("coverage_group") or threat.get("no_target_category")
    if group == "no_proof":
        return group
    if not threat.get("coverage_group") and summary_levels(status, threat):
        return "no_proof"
    return group if group in CATEGORY_LABELS else "gap"


def category_reason(threat):
    return threat.get("no_target_reason") or (threat.get("level_summary") or {}).get("reason")


GAP_FOUND_LABEL = "Proof found a gap (failing check)"
def gap_found(threat):
    """True when the threat has covers links and every proof behind them has a check that
    fails on purpose. That check is evidence of a gap, not a clean proof."""
    claims = [ln for ln in (threat or {}).get("links") or [] if (ln.get("relation") or "covers") == "covers"]
    return bool(claims) and all(
        ln.get("parts") and all(p.get("level") == "model_partly" for p in ln["parts"]) for ln in claims)
def gap_found_badge(threat):
    prov = " (provisional)" if "provisional" in str(threat.get("title") or "").lower() else ""
    return (f'<span class="cov-part" title="every linked model proof has a check that fails on purpose; '
            f'the failure is evidence of a gap, not of a handled threat">{esc(GAP_FOUND_LABEL + prov)}</span>')
def threat_badge(status, threat):
    group = coverage_group(status, threat)
    if group == "covered" and gap_found(threat):
        return gap_found_badge(threat)
    return category_badge(group)
def category_badge(group):
    if group in COVERAGE_LABELS:
        return f'<span class="{COVERAGE_CLASS[group]}">{esc(COVERAGE_LABELS[group])}</span>'
    cls = "nogap" if group == "gap" else "accepted"
    return f'<span class="{cls}">{esc(CATEGORY_LABELS[group])}</span>'


def category_html(status, threat):
    group = coverage_group(status, threat)
    reason = category_reason(threat)
    out = category_badge(group)
    if reason:
        out += f' <span class="catreason">{esc(reason)}</span>'
    return out


def outside_reason(threat):
    return ((threat.get("level_summary") or {}).get("reason")
            or ", ".join(threat.get("outside_components") or []))


def outside_html(status, threat):
    reason = outside_reason(threat)
    out = f'<span class="outside">{esc(outside_label(status))}</span>'
    if reason:
        out += f' <span class="muted">{esc(reason)}</span>'
    if threat.get("scope_reason"):
        out += f'<div class="muted">register: {esc(threat.get("scope_reason"))}</div>'
    return out


def nogap_html():
    return category_badge("gap")


def failing_marker(threat):
    ids = threat.get("failing_check_targets") or []
    if not ids:
        return ""
    return (f' <span class="failmark" title="a linked model proof has a check that fails on purpose">'
            f'failing check: {esc(", ".join(ids))}</span>')


def level_summary_text(status, threat):
    if threat_coverage(status, threat) == "outside_scope":
        reason = outside_reason(threat)
        return outside_label(status) + (f": {reason}" if reason else "")
    levels = summary_levels(status, threat)
    if not levels:
        reason = category_reason(threat)
        return CATEGORY_LABELS[coverage_group(status, threat)] + (f": {reason}" if reason else "")
    return " · ".join(level_label(status, lv) for lv in levels)


def level_summary_html(status, threat):
    if threat_coverage(status, threat) == "outside_scope":
        return outside_html(status, threat)
    levels = summary_levels(status, threat)
    if not levels:
        return category_html(status, threat)
    return (" · ".join(chip(status, lv) for lv in levels) + " "
            + threat_badge(status, threat) + failing_marker(threat))


def coverage_tag(status, threat):
    """Short marker after a threat in a list (Components tab)."""
    cov = threat_coverage(status, threat)
    if cov == "outside_scope":
        return f' <span class="outside">{esc(outside_label(status))}</span>'
    group = coverage_group(status, threat)
    if cov == "none" and group not in COVERAGE_LABELS:
        reason = category_reason(threat)
        cls = "nogap" if group == "gap" else "accepted"
        tip = f' title="{esc(reason)}"' if reason else ""
        return f' <span class="{cls}"{tip}>{esc(CATEGORY_LABELS[group])}</span>'
    return " " + category_badge(group)


def coverage_counts(status):
    """The groups, counted separately; "No verification target" (`gap`) counts real gaps only."""
    counts = {g: 0 for g in GROUPS}
    for th in status.get("threats") or []:
        counts[coverage_group(status, th)] += 1
    return counts


# The threat coverage summary table: (status, [(group, meaning)]).
SUMMARY_ROWS = (
    ("Linked to a target", (
        ("covered", "Every target linked by a covers link has a model proof"),
        ("partly", "At least one linked target has a model proof and at least one has none yet"),
        ("no_proof", "Linked, but no linked target has a proof yet"))),
    ("No target", (
        ("gap", "A real gap: a proof or a code change could close it"),
        ("by_design", "The message format or the spec accepts it"),
        ("trusted_dependency",
         "The defense rests on the crypto library or a trusted dependency, not on proven code"),
        ("not_provable", "A property Verus does not check, such as a code-review question"),
        ("not_applicable", "The threat cannot happen in this code"))),
    ("Out of scope", (
        ("outside_scope", "No covers link, and every component it is tagged with is an external node"),)),
)


def summary_group_html(status, group):
    if group == "outside_scope":
        return f'<span class="outside">{esc(outside_label(status))}</span>'
    return category_badge(group)


def coverage_summary_html(status):
    """Four columns (Status, Group, Count, What it means); the Status cell spans
    its groups; a Total row (the sum, which is the number of threats)."""
    c = coverage_counts(status)
    rows = []
    for label, groups in SUMMARY_ROWS:
        for i, (group, meaning) in enumerate(groups):
            cls = ' class="gaprow"' if group == "gap" else ""
            st = (f'<td class="st" rowspan="{len(groups)}">{esc(label)}</td>' if i == 0 else "")
            rows.append(f'<tr data-group="{group}"{cls}>{st}<td>{summary_group_html(status, group)}</td>'
                        f'<td class="num">{c[group]}</td><td>{esc(meaning)}</td></tr>')
    rows.append(f'<tr class="total" data-group="total"><td class="st"></td><td>Total</td>'
                f'<td class="num">{sum(c.values())}</td><td></td></tr>')
    return ('<div class="covsum" id="threat-coverage"><table class="grid covtab">'
            '<thead><tr><th>Status</th><th>Group</th><th class="num">Count</th><th>What it means</th></tr>'
            '</thead><tbody>' + "".join(rows) + '</tbody></table>'
            f'<p class="muted">{sum(1 for x in status.get("threats") or [] if coverage_group(status, x) == "covered" and gap_found(x))} '
            'of the covered threats are covered only by proofs that have a check failing on purpose. '
            'That failure is evidence of a gap, so these carry the label "Proof found a gap". '
            'Coverage says how many of the threat\'s linked targets have a model proof. '
            'It does not say a threat is handled, and it does not say the code is safe. A model proof '
            'checks a hand-written copy of the code under stated assumptions.</p></div>')


# ---------------------------------------------------------------- small pieces

def tag(cid):
    return f'<a class="tag" href="#c-{esc(cid)}" data-sel="{esc(cid)}">{esc(cid)}</a>'


def tags(ids):
    return " ".join(tag(c) for c in ids or []) or EMPTY


def target_link(tid, in_tab3=False):
    href = f"tt-{tid}" if in_tab3 else f"t-{tid}"
    return f'<a class="xl" href="#{esc(href)}">{esc(tid)}</a>'


def threat_link(tid):
    """A link to a threat card. Attack trees (AT ids) have no section on the
    page, so their ids are shown as plain text."""
    if str(tid).startswith("AT"):
        return f'<span class="xl" title="attack tree">{esc(tid)}</span>'
    return f'<a class="xl" href="#th-{esc(tid)}">{esc(tid)}</a>'


def attrs_comps(ids):
    return esc(" ".join(ids or []))


def source_missing(status, key):
    st = (status.get("source_status") or {}).get(key) or {}
    if st.get("status") in (None, "ok"):
        return ""
    detail = f" ({esc(st.get('detail'))})" if st.get("detail") else ""
    return f'<p class="missing">source missing: {esc(st.get("path"))}{detail}</p>'


def ul(items):
    items = [i for i in items or [] if i not in (None, "")]
    if not items:
        return EMPTY
    return "<ul>" + "".join(f"<li>{esc(i)}</li>" for i in items) + "</ul>"


def kv(rows):
    return ('<table class="kv">' + "".join(f"<tr><th>{esc(k)}</th><td>{v}</td></tr>" for k, v in rows)
            + "</table>")


def filter_section(sec_id, head, rows, table=True):
    """A filterable block: items (class fi) live in .home; the page's JS moves
    items tagged only at an ancestor of the selected module into .cratehome."""
    if table:
        home = f'<table class="grid"><thead>{head}</thead><tbody class="home">{rows}</tbody></table>'
        crate = (f'<table class="grid"><thead>{head}</thead><tbody class="cratehome"></tbody></table>')
    else:
        home = f'<div class="home">{rows}</div>'
        crate = '<div class="cratehome"></div>'
    return (f'<div class="fsec" id="{esc(sec_id)}">{home}'
            f'<div class="crategrp"><h4>tagged at crate level (or a parent module of the selection)</h4>'
            f'{crate}</div><p class="empty">Nothing here is tagged with the selected component.</p></div>')


# ---------------------------------------------------------------- indexes

class Index:
    def __init__(self, status):
        self.status = status
        self.comps = {c["id"]: c for c in status.get("components") or []}
        self.tbs = {b["id"]: b for b in status.get("trust_boundaries") or []}
        self.targets = {t["id"]: t for t in status.get("targets") or []}
        self.assets = {a["id"]: a for a in status.get("assets") or []}
        self.rrs = {r["id"]: r for r in status.get("residual_risks") or []}
        self.threats = {t["id"]: t for t in status.get("threats") or []}
        self.children = {}
        for c in status.get("components") or []:
            self.children.setdefault(c.get("parent"), []).append(c)
        # target id -> [(threat or attack-tree id, link)]
        self.links_by_target = {}
        for item in (status.get("threats") or []) + (status.get("attack_trees") or []):
            for ln in item.get("links") or []:
                self.links_by_target.setdefault(ln.get("target"), []).append((item["id"], ln))

    def register_threats(self, tid):
        return [i for i, ln in self.links_by_target.get(tid, []) if ln.get("in_register")]

    def register_claim_threats(self, tid):
        """Register threats on `covers` / `limits` links only: the set the
        `threat-links-agree` check and the JSON `link_drift` compare (a
        `related` link is context, not a claim)."""
        return [i for i, ln in self.links_by_target.get(tid, [])
                if ln.get("in_register") and (ln.get("relation") or "covers") in ("covers", "limits")]

    def yaml_threats(self, tid):
        return list((self.targets.get(tid) or {}).get("threats") or [])

    def threat_boundaries(self, th):
        out = []
        for b in list(th.get("boundaries") or []) + [r.get("boundary") for r in th.get("relies_on") or []]:
            if b and b not in out:
                out.append(b)
            for m in (self.tbs.get(b) or {}).get("maps_to") or []:
                if m not in out:
                    out.append(m)
        return out

    def crate_of(self, cid):
        c = self.comps.get(cid)
        while c and c.get("parent"):
            c = self.comps.get(c["parent"])
        return c


def link_lists_differ(ix, tid):
    return sorted(set(ix.register_claim_threats(tid))) != sorted(set(ix.yaml_threats(tid)))


def both_lists(ix, tid):
    reg = ", ".join(sorted(set(ix.register_claim_threats(tid)))) or "none"
    yml = ", ".join(sorted(set(ix.yaml_threats(tid)))) or "none"
    return f"{tid}: register {reg} · recommendations YAML {yml}"


# ---------------------------------------------------------------- header

def tile(num, label, sub=None):
    extra = f'<div class="cmd">{esc(sub)}</div>' if sub else ""
    return (f'<div class="tile"><div class="num">{num}</div><div class="lbl">{esc(label)}</div>{extra}</div>')


def render_summary(status):
    """The summary strip under the header. Every number is read from status["summary"]
    and the other status keys; nothing is computed from prose."""
    s = status.get("summary") or {}
    tg, th, bg, pf = (s.get("targets") or {}), (s.get("threats") or {}), (s.get("bugs") or {}), (s.get("proofs") or {})
    tiles = [tile(esc(tg.get("total")), "targets",
                  f"{tg.get('threat')} threat-driven, {tg.get('capability')} capability-driven"
                  + (f"; retired: {', '.join(tg['retired'])}" if tg.get("retired") else ""))]
    counts = status.get("level_counts") or {}
    lv = "".join(f'<div>{chip(status, k)} <b>{esc(counts.get(k, 0))}</b></div>' for k in ladder_order(status))
    tiles.append(f'<div class="tile wide"><div class="lvl">{lv}</div><div class="lbl">targets by level</div></div>')
    risk = th.get("by_risk") or {}
    tiles.append(tile(esc(th.get("total")), "threats",
                      ", ".join(f"{k} {v}" for k, v in risk.items()) or None))
    cov = th.get("coverage") or {}
    groups = (status.get("threat_coverage") or {}).get("groups") or {}
    gaps = sum(1 for x in status.get("threats") or []
               if coverage_group(status, x) == "covered" and gap_found(x))
    tiles.append(tile(esc(cov.get("covered", 0)) + " covered", "threats by coverage",
                      f"{gaps} of these only through a proof with a failing check; partly {cov.get('partly', 0)}; linked, no proof yet {groups.get('no_proof', 0)}; "
                      f"no target {sum(v for k, v in groups.items() if k in CATEGORY_LABELS)}; "
                      f"outside {cov.get('outside_scope', 0)}"))
    tiles.append(tile(f"{esc(bg.get('open'))} open, {esc(bg.get('fixed'))} fixed", "bugs",
                      f"{bg.get('total')} reports"))
    tiles.append(tile(esc(pf.get("run")) + " proof files run", "Verus runs",
                      f"{pf.get('intentional_failing_checks')} intentional failing checks in "
                      f"{len(pf.get('targets_with_failing_checks') or [])} proofs"))
    v = status.get("verus") or {}
    tiles.append(tile(esc((status.get("generated") or "")[:10]), "snapshot date",
                      f"commit {status.get('repo_sha')}; Verus {v.get('version') or 'not run'}"))
    return '<div class="tiles">' + "".join(tiles) + "</div>"


def render_warnbar(status):
    bad = [c for c in status.get("checks") or [] if c.get("status") != "ok"]
    missing = [v for v in (status.get("source_status") or {}).values() if v.get("status") != "ok"]
    if not bad and not missing:
        return ""
    items = []
    for c in bad:
        lines = "".join(f"<li>{esc(d)}</li>" for d in c.get("detail") or [])
        items.append(f'<li class="ck-{esc(c.get("status"))}"><b>{esc(c.get("id"))}</b>: '
                     f'{esc(c.get("status"))}<ul>{lines}</ul></li>')
    for v in missing:
        items.append(f'<li class="ck-warn"><b>source missing</b>: {esc(v.get("path"))} '
                     f'({esc(v.get("status"))}{": " + esc(v.get("detail")) if v.get("detail") else ""})</li>')
    return (f'<details class="warnbar" open><summary>{len(bad)} drift check(s) not ok'
            f'{", " + str(len(missing)) + " source(s) missing" if missing else ""}'
            f' (the generator compares the sources; nothing here was fixed by hand)</summary>'
            '<p class="muted">A warn line means two sources differ or a tag looks odd. It is a note to read, '
            'not a failed proof. A fail line means the generator stopped.</p>'
            f'<ul>{"".join(items)}</ul></details>')


def render_header(status):
    scope = status.get("scope_statement")
    return (
        f'<header><h1>{esc(status.get("profile"))} verification dashboard</h1>'
        f'<div class="sub">Generated {esc(status.get("generated"))} at commit '
        f'<code>{esc(status.get("repo_sha"))}</code> · status schema v{esc(status.get("schema_version"))}'
        f' · toolkit {esc(status.get("toolkit_version"))}</div>'
        f'<div class="snap">{esc(status.get("snapshot_note"))}</div>'
        + (f'<div class="scope">{esc(scope)}</div>' if scope else "") + '</header>'
        f'<div class="wrap">{render_warnbar(status)}{render_summary(status)}'
        '<nav class="tabbar"><button type="button" data-tab="targets">Verification Targets</button>'
        '<button type="button" data-tab="components">Components</button>'
        '<button type="button" data-tab="threats">Threat model</button>'
        '<button type="button" data-tab="verus">Verus runs</button>'
        '<span id="selchip">Selected component: <b id="selname"></b> '
        '<button type="button" id="selclear">clear</button></span></nav>'
    )


# ---------------------------------------------------------------- tab 1

def origin_badge(origin):
    return f'<span class="origin {"cap" if origin == "capability" else "thr"}">{esc(origin)}</span>'


def proof_cell(t):
    p = t.get("proof")
    if not p:
        return '<span class="muted">no proof run</span>'
    return (f'<div class="mono">{esc(p.get("file"))}</div>'
            f'<div class="muted">Verus printed:</div><code>{esc(p.get("result_line"))}</code>'
            + (f'<div class="muted">failing on purpose: {esc(", ".join(p.get("failing") or []))}</div>'
               if p.get("failing") else ""))


def bug_links(ids):
    return " ".join(f'<a class="xl" href="#bug-{esc(b)}">{esc(b)}</a>' for b in ids or []) or EMPTY


def card_html(status, t):
    """The plain-language card of a target, from the descriptions (copied from the cards)."""
    d = t.get("description") or {}
    if not any(d.get(k) for k in ("area", "risk", "checks", "not_shown")):
        return '<span class="muted">no description</span>'
    not_started = any(p.get("level") == "not_started" for p in t.get("parts") or [])
    title = d.get("title") or t.get("title")
    prov = ' <span class="prov">provisional</span>' if "provisional" in str(title).lower() else ""
    not_shown = d.get("not_shown") or ""
    if not_started and not_shown:
        not_shown = "No proof exists yet, so nothing here is machine-checked. " + not_shown
    rows = [("Area", esc(d.get("area"))), ("Risk", esc(d.get("risk"))),
            ("What a proof would check" if not_started else "What the proof checks", esc(d.get("checks"))),
            ("What it does not show", esc(not_shown))]
    if d.get("failure_explanation"):
        rows.append(("Why a check fails on purpose", esc(d.get("failure_explanation"))))
    notes = [n for n in d.get("notes") or [] if n]
    if notes:
        rows.append(("Notes", "<ul>" + "".join(f"<li>{esc(n)}</li>" for n in notes) + "</ul>"))
    return f'<div class="card2"><div class="ctitle">{esc(title)}{prov}</div>{kv(rows)}</div>'


def render_targets(status, ix):
    by_level = status.get("level_counts") or {}
    ladder = render_ladder(status, by_level)
    head = ("<tr><th>Rank</th><th>Target</th><th>Threats</th><th>Property</th><th>Level</th>"
            "<th>Proof run</th><th>Bugs</th><th>Components</th><th>Score</th><th>YAML status</th></tr>")
    rows = []
    for t in status.get("targets") or []:
        tid = t["id"]
        origin = t.get("origin") or "threat"
        d = t.get("description") or {}
        plain = d.get("title") or t.get("title")
        thr = []
        for i, ln in ix.links_by_target.get(tid, []):
            if not ln.get("in_register"):
                continue
            rel = ln.get("relation") or "covers"
            extra = "" if rel == "covers" else f' <span class="rel">({esc(rel)})</span>'
            if not ln.get("in_recommendations"):
                extra += ' <span class="muted">register only</span>'
            thr.append(threat_link(i) + extra)
        reg = set(ix.register_threats(tid))
        for i in ix.yaml_threats(tid):
            if i not in reg:
                thr.append(threat_link(i) + ' <span class="muted">YAML only</span>')
        if link_lists_differ(ix, tid):
            thr.append(f'<span class="drift" title="register and recommendations YAML threat lists differ">'
                       f'link drift</span><div class="mono">{esc(both_lists(ix, tid))}</div>')
        drift = ""
        if t.get("drift"):
            drift = ' <span class="drift" title="the YAML status disagrees with the profile level">drift</span>'
        elif t.get("drift") is None:
            drift = ' <span class="muted">(no YAML status)</span>'
        score = EMPTY if t.get("score") is None else esc(t.get("score"))
        rank = EMPTY if t.get("rank") is None else esc(t.get("rank"))
        rows.append(
            f'<tr class="trow" id="t-{esc(tid)}" data-comps="{attrs_comps(t.get("components"))}" '
            f'data-origin="{esc(origin)}"><td class="score">{rank}</td>'
            f'<td class="id">{esc(tid)} {origin_badge(origin)}<div class="plain">{esc(plain)}</div></td>'
            f'<td>{"<br>".join(thr) or EMPTY}</td>'
            f'<td>{esc(t.get("property"))}</td><td>{part_chips(status, t.get("parts"))}</td>'
            f'<td>{proof_cell(t)}</td><td>{bug_links(t.get("bugs"))}</td>'
            f'<td>{tags(t.get("components"))}</td><td class="score">{score}</td>'
            f'<td class="mono">{dash(t.get("yaml_status"))}{drift}</td></tr>')
        rows.append(f'<tr class="det" data-for="{esc(tid)}"><td colspan="10"><details id="td-{esc(tid)}">'
                    f'<summary>Card and details for {esc(tid)}</summary>{card_html(status, t)}'
                    f'{target_details(t)}</details></td></tr>')
    return (
        '<section class="panel" id="p-targets" data-tab="targets"><h2>Verification Targets</h2>'
        + source_missing(status, "target_descriptions")
        + ladder
        + '<div class="bar"><strong>Origin:</strong>'
        '<button type="button" data-origin="all">All</button>'
        '<button type="button" data-origin="threat">Threat-driven</button>'
        '<button type="button" data-origin="capability">Capability-driven</button>'
        '<span class="filtnote"></span></div>'
        '<p class="muted">Rank and score are copied from the ranked table in the targets doc. They are '
        'not computed here and a proof does not change them. Each target has one part at one level. '
        'Every model proof checks a hand-written copy of the code, not the code that ships. The cards '
        'are plain-language summaries, not proofs.</p>'
        f'<table class="grid targets"><thead>{head}</thead><tbody>{"".join(rows)}</tbody></table></section>'
    )


def render_ladder(status, by_level):
    """The honesty ladder with the number of targets at each level. Every ladder
    level gets a row; a level with no target shows 0."""
    rows = "".join(
        f'<tr><td>{esc(level_number(status, lv))}</td><td>{chip(status, lv)}</td>'
        f'<td class="mono">{esc(lv)}</td><td>{esc(level_meaning(status, lv))}</td>'
        f'<td class="num{"" if n else " zero"}">{n}</td></tr>'
        for lv in ladder_order(status) for n in [by_level.get(lv, 0)])
    return (
        '<h3 id="ladder">The honesty ladder</h3><table class="grid ladder"><thead><tr><th>#</th>'
        '<th>Level</th><th>Key</th><th>Meaning</th><th>Targets</th></tr></thead>'
        f'<tbody>{rows}</tbody></table>'
        '<p class="muted">Targets: how many targets sit at that level. A level is never shown as an '
        'upgrade of the one below it. Only the first level is coloured green, because only it would '
        'mean Verus checked the shipped code.</p>'
    )


def target_details(t):
    oracle = t.get("oracle") or {}
    findings = [f"{f.get('id')}: {f.get('summary')}" for f in t.get("findings") or []]
    return kv([
        ("Technical name", dash(t.get("title"))),
        ("Agent", dash(t.get("agent"))),
        ("Effort", dash(t.get("effort"))),
        ("Recommendations YAML id", dash(t.get("yaml_id"))),
        ("Origin source", dash(t.get("origin_source"))),
        ("Spec references", ul(t.get("spec_refs"))),
        ("Status source", dash(t.get("status_source"))),
        ("Ranked table status (text)", dash(oracle.get("status_text"))),
        ("Proofs written status (text)", dash(oracle.get("proofs_written_status"))),
        ("Level check", ul(t.get("oracle_mismatch")) if t.get("oracle_mismatch") else "no difference found"),
        ("Findings", ul(findings) if findings else
         ("see Why a check fails on purpose, in the card above" if (t.get("proof") or {}).get("failing")
          else "none recorded")),
        ("Mutation checks", dash(t.get("mutation_line") or "not recorded")),
    ])


# ---------------------------------------------------------------- tab 2

def render_tree_node(ix, c):
    kids = ix.children.get(c["id"]) or []
    marks = []
    if c.get("no_spec"):
        marks.append('<span class="muted">no spec</span>')
    label = (f'<a class="tn" href="#c-{esc(c["id"])}" data-sel="{esc(c["id"])}">{esc(c.get("name"))}</a> '
             + " ".join(marks))
    if kids and c.get("kind") != "external":
        inner = "".join(render_tree_node(ix, k) for k in kids)
        return f'<li><details data-node="{esc(c["id"])}"><summary>{label}</summary><ul>{inner}</ul></details></li>'
    return f"<li>{label}</li>"


def verus_reminder(ix, c):
    crate = ix.crate_of(c["id"])
    text = ((crate or {}).get("spec") or {}).get("purpose") or ""
    hits = [s.strip() for s in re.split(r"(?<=\.)\s+", text) if "verus!" in s]
    return " ".join(hits)


def render_spec(status, ix, c):
    spec = c.get("spec") or {}
    no_spec = c.get("no_spec")
    if c.get("verus_enabled") is True:
        vc = "yes (crate value)"
    elif c.get("verus_enabled") is False:
        vc = "no"
    else:
        vc = "unknown"
    reminder = verus_reminder(ix, c) if c.get("kind") != "external" else ""
    vc_html = esc(vc) + (f'<div class="muted">{esc(reminder)}</div>' if reminder else "")
    trusts = []
    for b in spec.get("trusts") or []:
        tb = ix.tbs.get(b) or {}
        trusts.append(f"<li><b>{esc(b)}</b> {esc(tb.get('what'))}"
                      f'<div class="muted">ladder level: {dash(tb.get("ladder_level"))}</div></li>')
    tgt = [f'<li>{target_link(x.get("target"))} {chip(status, x.get("level"), x.get("part"))}</li>'
           for x in c.get("targets") or []]
    thr = [f"{threat_link(t)} {esc((ix.threats.get(t) or {}).get('title'))}"
           + (coverage_tag(status, ix.threats[t]) if t in ix.threats else "") for t in c.get("threats") or []]
    ast = [f'<a class="xl" href="#as-{esc(a)}">{esc(a)}</a> {esc((ix.assets.get(a) or {}).get("name"))}'
           for a in c.get("assets") or []]
    if no_spec:
        purpose = inputs = outputs = f'<span class="nospec">no spec</span> <span class="muted">({esc(no_spec)})</span>'
    else:
        purpose = dash(spec.get("purpose"))
        inputs, outputs = ul(spec.get("inputs")), ul(spec.get("outputs"))
    rows = [
        ("Purpose", purpose), ("Inputs", inputs), ("Outputs", outputs),
        ("What it trusts", "<ul>" + "".join(trusts) + "</ul>" if trusts else EMPTY),
        ("Verus-checked", vc_html),
        ("Unsafe", dash(c.get("unsafe"))),
        ("Targets and levels", "<ul>" + "".join(tgt) + "</ul>" if tgt else EMPTY),
        ("Threats", "<br>".join(thr) or EMPTY),
        ("Assets", "<br>".join(ast) or EMPTY),
        ("Spec references", ul(spec.get("spec_refs"))),
        ("Source", dash(spec.get("source")) + (f'<div class="muted">{esc(c.get("spec_source_detail"))}</div>'
                                              if c.get("spec_source_detail") else "")),
    ]
    if c.get("note"):
        rows.insert(4, ("Note", esc(c.get("note"))))
    where = esc(c.get("path")) if c.get("path") else "external"
    return (f'<div class="spec" id="c-{esc(c["id"])}" data-comp="{esc(c["id"])}">'
            f'<h3>{esc(c.get("name"))} <small class="mono">{esc(c["id"])} · {esc(c.get("kind"))} · {where}</small></h3>'
            '<p class="agentnote">Description written by an agent (spec extraction), not a proof.</p>'
            f'{kv(rows)}</div>')


def render_diagram(status, key, d, extra_cls="", attrs=""):
    title = {"architecture": "Architecture (crates, externals, trust boundaries)",
             "dataflow_decrypt": "Dataflow: decrypt", "dataflow_encrypt": "Dataflow: encrypt"}.get(key)
    derived = (f'<div class="muted">derived: {esc(d.get("derived_from"))}</div>'
               if d.get("derived_from") else "")
    if title is None and d.get("crate"):
        title = f"Modules of {d['crate']}"
    title = title or key
    text = d.get("mermaid") or ""
    gates = d.get("gates") or []
    legend = ""
    if gates:
        legend = "<div class=\"muted\">Gate colours come from the status data: " + "; ".join(
            f"{esc(g.get('token'))} {esc(g.get('target'))}{'(' + esc(g.get('part')) + ')' if g.get('part') else ''} "
            f"{chip(status, g.get('level')) if g.get('level') else '(no level)'}" for g in gates) + "</div>"
    chk = d.get("check") or {}
    warn = ""
    if chk.get("missing") or chk.get("unknown"):
        warn = (f'<p class="missing">diagram check {esc(chk.get("status"))}: missing '
                f'{esc(", ".join(chk.get("missing") or [])) or "none"}; unknown '
                f'{esc(", ".join(chk.get("unknown") or [])) or "none"}</p>')
    return (f'<div class="diag {extra_cls}" data-key="{esc(key)}" {attrs}><h4>{esc(title)} '
            f'<small class="mono">{esc(d.get("source"))}</small></h4>{derived}{warn}{legend}'
            f'<pre class="mermaid" data-key="{esc(key)}">{esc(text)}</pre>'
            f'<pre class="mmd-src">{esc(text)}</pre></div>')


def render_components(status, ix):
    roots = [c for c in ix.children.get(None, []) if c.get("kind") != "external"]
    externals = [c for c in ix.children.get(None, []) if c.get("kind") == "external"]
    tree = ('<ul class="tree">' + "".join(render_tree_node(ix, c) for c in roots) + "</ul>"
            '<h4>External (not expanded)</h4><ul class="tree">'
            + "".join(render_tree_node(ix, c) for c in externals) + "</ul>")
    specs = "".join(render_spec(status, ix, c) for c in status.get("components") or [])
    diagrams = status.get("diagrams") or {}
    blocks = []
    order = ["architecture"] + sorted(k for k in diagrams if k.startswith("modules_")) + \
            ["dataflow_decrypt", "dataflow_encrypt"]
    order += [k for k in sorted(diagrams) if k not in order]
    for key in order:
        d = diagrams.get(key)
        if not d:
            continue
        if d.get("crate"):
            blocks.append(render_diagram(status, key, d, "moddiag", f'data-crate="{esc(d["crate"])}"'))
        else:
            blocks.append(render_diagram(status, key, d))
    return (
        '<section class="panel" id="p-components" data-tab="components"><h2>Components</h2>'
        + source_missing(status, "components") + source_missing(status, "diagrams")
        + '<div class="c2"><nav class="treebox"><h4>Crates and modules</h4>' + tree + "</nav>"
        '<div class="specs"><p class="hint">Select a component in the tree, a diagram, or any component tag. '
        'Selecting a crate includes its modules. The per-crate module diagram appears when a crate or one '
        'of its modules is selected.</p>' + specs + "</div></div>"
        '<h3>Diagrams</h3><p class="muted">Rendered in the browser from the Mermaid text below each diagram; '
        'click a node to select its component or open its target.</p>' + "".join(blocks) + "</section>"
    )


# ---------------------------------------------------------------- tab 3

def render_assets(status, ix):
    head = ("<tr><th>Id</th><th>Asset</th><th>C</th><th>I</th><th>A</th><th>Components</th>"
            "<th>Scope</th><th>Source</th></tr>")
    rows = []
    for n, a in enumerate(status.get("assets") or []):
        scope = (f'<span class="oos">out of scope: {esc(a.get("scope_reason"))}</span>'
                 if a.get("scope") == "out_of_scope" else "in scope")
        rows.append(f'<tr class="fi" id="as-{esc(a["id"])}" data-ord="{n}" data-comps="{attrs_comps(a.get("components"))}">'
                    f'<td class="id">{esc(a["id"])}</td><td>{esc(a.get("name"))}'
                    f'{"<div class=muted>" + esc(a.get("notes")) + "</div>" if a.get("notes") else ""}</td>'
                    f'<td>{dash(a.get("confidentiality"))}</td><td>{dash(a.get("integrity"))}</td>'
                    f'<td>{dash(a.get("availability"))}</td><td>{tags(a.get("components"))}</td>'
                    f'<td>{scope}</td><td class="muted">{esc(a.get("source"))}</td></tr>')
    return filter_section("sec-assets", head, "".join(rows))


def render_adversaries(status):
    head = ("<tr><th>Id</th><th>Adversary model</th><th>Capabilities</th><th>Relevant attacks</th>"
            "<th>Components</th><th>Source</th></tr>")
    rows = []
    for n, m in enumerate(status.get("adversary_models") or []):
        rows.append(f'<tr class="fi" id="am-{esc(m["id"])}" data-ord="{n}" data-comps="{attrs_comps(m.get("components"))}">'
                    f'<td class="id">{esc(m["id"])}</td><td>{esc(m.get("name"))}</td>'
                    f'<td>{dash(m.get("capabilities"))}</td><td>{dash(m.get("relevant_attacks"))}</td>'
                    f'<td>{tags(m.get("components"))}</td><td class="muted">{esc(m.get("source"))}</td></tr>')
    return filter_section("sec-adversaries", head, "".join(rows))


def render_actors(status):
    head = ("<tr><th>Id</th><th>Actor</th><th>Adversary model</th><th>Capabilities</th>"
            "<th>Components</th><th>Source</th></tr>")

    def rows_for(kind_pred, offset):
        out = []
        for n, a in enumerate(status.get("threat_actors") or []):
            if not kind_pred(a.get("kind")):
                continue
            am = (f'<a class="xl" href="#am-{esc(a["adversary_model"])}">{esc(a["adversary_model"])}</a>'
                  if a.get("adversary_model") else EMPTY)
            note = " ".join(x for x in (a.get("description"), a.get("note")) if x)
            out.append(f'<tr class="fi" id="ta-{esc(a["id"])}" data-ord="{n + offset}" '
                       f'data-comps="{attrs_comps(a.get("components"))}"><td class="id">{esc(a["id"])}</td>'
                       f'<td>{esc(a.get("name"))}{"<div class=muted>" + esc(note) + "</div>" if note else ""}</td>'
                       f'<td>{am}</td><td>{dash(a.get("capabilities"))}</td><td>{tags(a.get("components"))}</td>'
                       f'<td class="muted">{esc(a.get("source"))}</td></tr>')
        return "".join(out)
    threat = filter_section("sec-actors", head, rows_for(lambda k: k != "legitimate", 0))
    legit = filter_section("sec-actors-legit", head, rows_for(lambda k: k == "legitimate", 1000))
    return threat + f'<details class="legit"><summary>Legitimate actors</summary>{legit}</details>'


def link_line(status, ix, ln, in_tab3=True):
    rel = ln.get("relation") or "YAML only"
    note = f'<div class="muted">{esc(ln.get("note"))}</div>' if ln.get("note") else ""
    relies = (f'<div class="muted">relies on: {esc(ln.get("relies_on_text"))}</div>'
              if ln.get("relies_on_text") else "")
    drift = ""
    if ln.get("drift"):
        drift = (f' <span class="drift" title="register and recommendations YAML disagree">drift</span>'
                 f'<div class="mono">{esc(both_lists(ix, ln.get("target")))}</div>')
    return (f'<div class="link">{target_link(ln.get("target"), in_tab3)} <span class="rel">{esc(rel)}</span> '
            f'{part_chips(status, ln.get("parts"))}{drift}{relies}{note}</div>')


def links_block(status, ix, links, empty=None):
    groups = {"covers": [], "limits": [], "related": [], None: []}
    for ln in links or []:
        groups.setdefault(ln.get("relation"), []).append(ln)
    rows = [("Targets (covers)", "".join(link_line(status, ix, ln) for ln in groups["covers"])
             or empty or nogap_html())]
    for rel, title in (("limits", "Limits (shown, not counted)"), ("related", "Related (shown, not counted)"),
                       (None, "Only in the recommendations YAML (not counted)")):
        if groups.get(rel):
            rows.append((title, "".join(link_line(status, ix, ln) for ln in groups[rel])))
    for rel, lns in groups.items():
        if rel not in ("covers", "limits", "related", None) and lns:
            rows.append((f"{rel} (not counted)", "".join(link_line(status, ix, ln) for ln in lns)))
    return rows


def risk_badge(risk):
    cls = "risk-" + re.sub(r"[^A-Za-z]", "", str(risk or "none"))
    return f'<span class="risk {esc(cls)}">{esc(risk or "unrated")}</span>'


def render_threat_card(status, ix, th, n):
    bnds = []
    for b in th.get("boundaries") or []:
        tb = ix.tbs.get(b) or {}
        maps = tb.get("maps_to") or []
        bnds.append(f'<span title="{esc(tb.get("what"))}"><b>{esc(b)}</b>'
                    f'{" → " + esc(", ".join(maps)) if maps else ""}</span>')
    assets = [f'<a class="xl" href="#as-{esc(a)}">{esc(a)}</a> {esc((ix.assets.get(a) or {}).get("name"))}'
              for a in th.get("assets") or []]
    rrs = [f"<b>{esc(r)}</b> {esc((ix.rrs.get(r) or {}).get('risk'))}" for r in th.get("residual_risks") or []]
    relies = [f"<li>{esc(r.get('check'))} <span class=\"mono\">{esc(r.get('where'))}</span> behind "
              f"<b>{esc(r.get('boundary'))}</b> <span class=\"muted\">(boundary ladder level: "
              f"{dash(r.get('level'))})</span></li>" for r in th.get("relies_on") or []]
    rows = [
        ("Rating", f"{risk_badge(th.get('risk'))} severity {dash(th.get('severity'))}, "
                   f"likelihood {dash(th.get('likelihood'))}"),
        ("Level summary", level_summary_html(status, th)
         + '<div class="muted">levels of the parts of its covers links only, from the status data</div>'),
        ("Assets", "<br>".join(assets) or EMPTY),
    ]
    if th.get("impact_text"):
        rows.append(("Impact", esc(th.get("impact_text"))))
    rows += [
        ("Trust boundaries", "<br>".join(bnds) or EMPTY),
        ("Entry point", dash(th.get("entry_point"))),
        ("Actors", esc(", ".join(th.get("actors"))) if th.get("actors") else EMPTY),
        ("Components", tags(th.get("components"))),
        ("Bugs", bug_links(th.get("bugs"))),
        ("Residual risks", "<br>".join(rrs) or EMPTY),
        ("Spec text (not a level)", dash(th.get("spec_note"))),
        ("Relies on", "<ul>" + "".join(relies) + "</ul>" if relies else EMPTY),
    ]
    cov = threat_coverage(status, th)
    empty = (outside_html(status, th) if cov == "outside_scope"
             else category_html(status, th) if coverage_group(status, th) not in COVERAGE_LABELS
             and cov == "none" else None)
    rows += links_block(status, ix, th.get("links"), empty)
    if th.get("link_drift"):
        tids = sorted({ln.get("target") for ln in th.get("links") or [] if ln.get("drift")})
        rows.append(("Link drift", '<span class="drift">drift</span> the register and the recommendations '
                     'YAML list different threats for: ' + "".join(
                         f'<div class="mono">{esc(both_lists(ix, t))}</div>' for t in tids)))
    if th.get("notes"):
        rows.append(("Notes", esc(th.get("notes"))))
    rows.append(("Source", esc(th.get("source"))))
    head = ""
    if th.get("outside_components") or cov == "outside_scope":
        head += f' <span class="outside">{esc(outside_label(status))}</span>'
    group = coverage_group(status, th)
    if group != "outside_scope":
        head += " " + threat_badge(status, th)
    head += failing_marker(th)
    return (f'<div class="card fi" id="th-{esc(th["id"])}" data-ord="{n}" '
            f'data-comps="{attrs_comps(th.get("components"))}" data-tbs="{attrs_comps(ix.threat_boundaries(th))}">'
            f'<h4>{esc(th["id"])} {esc(th.get("title"))}{head}</h4>{kv(rows)}</div>')


def render_stride(status, ix):
    out = []
    threats = status.get("threats") or []
    for letter, name in STRIDE:
        group = [t for t in threats if t.get("stride") == letter]
        cards = "".join(render_threat_card(status, ix, t, n) for n, t in enumerate(group))
        out.append(f'<h4 class="stride">{esc(letter)}: {esc(name)} ({len(group)})</h4>'
                   + filter_section(f"sec-stride-{letter}", "", cards, table=False))
    other = [t for t in threats if t.get("stride") not in dict(STRIDE)]
    if other:
        cards = "".join(render_threat_card(status, ix, t, n) for n, t in enumerate(other))
        out.append('<h4 class="stride">Other</h4>' + filter_section("sec-stride-other", "", cards, table=False))
    return "".join(out)


def render_target_subview(status, ix):
    head = "<tr><th>Target</th><th>Traces to (register)</th><th>Recommendations YAML</th><th>Level</th><th>Components</th></tr>"
    rows = []
    for n, t in enumerate(status.get("targets") or []):
        tid = t["id"]
        reg = []
        for i, ln in ix.links_by_target.get(tid, []):
            if ln.get("in_register"):
                reg.append(f'{threat_link(i)} <span class="rel">{esc(ln.get("relation") or "covers")}</span>')
        yml = " ".join(threat_link(i) for i in ix.yaml_threats(tid)) or "none"
        drift = (f' <span class="drift">drift</span>' if link_lists_differ(ix, tid) else "")
        rows.append(f'<tr class="fi" id="tt-{esc(tid)}" data-ord="{n}" data-comps="{attrs_comps(t.get("components"))}">'
                    f'<td class="id">{target_link(tid)}<div class="muted">{esc(t.get("title"))}</div></td>'
                    f'<td>{"<br>".join(reg) or "none"}{drift}</td><td>{yml}</td>'
                    f'<td>{part_chips(status, t.get("parts"))}</td><td>{tags(t.get("components"))}</td></tr>')
    return filter_section("sec-targets3", head, "".join(rows))


def render_bugs(status, ix):
    """The bug reports: status from the bug index, plain text and the relation to a proof from the cards."""
    rows = []
    for b in status.get("bugs") or []:
        state = "open" if b.get("open") else "fixed"
        rel = b.get("relation") or {}
        thr = " ".join(threat_link(x) for x in b.get("threats") or []) or EMPTY
        tg = " ".join(target_link(x, True) for x in b.get("targets") or []) or EMPTY
        rows.append(
            f'<tr id="bug-{esc(b["id"])}"><td class="id">{esc(b["id"])}</td>'
            f'<td>{esc(b.get("plain") or b.get("title_doc"))}'
            f'<div class="muted">{esc(b.get("title_doc"))} · {esc(b.get("component"))}</div></td>'
            f'<td><span class="bug-{state}">{esc(state)}</span><div class="muted">{esc(b.get("status_doc"))}</div></td>'
            f'<td>{esc(b.get("severity"))}<div class="muted">confidence {esc(b.get("confidence"))}</div></td>'
            f'<td>{thr}</td><td>{tg}</td>'
            f'<td>{esc(rel.get("text")) if rel.get("text") else EMPTY}'
            f'{"<div class=muted>" + esc(rel.get("kind")) + "</div>" if rel.get("kind") else ""}</td></tr>')
    head = ("<tr><th>Bug</th><th>What it is</th><th>Status</th><th>Severity</th><th>Threats</th>"
            "<th>Targets</th><th>What a proof shows about it</th></tr>")
    return (f'<table class="grid bugs"><thead>{head}</thead><tbody>{"".join(rows)}</tbody></table>'
            if rows else '<p class="missing">source missing: no bug index was read</p>')


def render_threats(status, ix):
    missing = source_missing(status, "threat_register")
    nav = ('<p class="subnav"><a href="#h3-assets">Assets</a> · <a href="#h3-adv">Adversary models</a> · '
           '<a href="#h3-actors">Threat actors</a> · '
           '<a href="#h3-stride">STRIDE register</a> · <a href="#h3-bugs">Bugs</a> · '
           '<a href="#h3-targets">Targets</a></p>')
    adv = status.get("adversary_models") or []
    return (
        '<section class="panel" id="p-threats" data-tab="threats"><h2>Threat model</h2>' + missing + nav
        + '<p class="muted">From the structured threat register. Levels on links are copied from the status '
        'data at this run, never from the register. Only covers links count toward a level summary. '
        'A covers link says a target checks something about the code the threat concerns. It does not '
        'say the threat is handled, and no model proof shows that the shipped code is safe. '
        'Selecting an external node shows the threats whose trust boundaries or relies-on checks name its '
        'boundary.</p><p class="filtnote"></p>'
        + '<h3 id="h3-assets">Assets</h3>' + render_assets(status, ix)
        + ('<h3 id="h3-adv">Adversary models</h3>' + render_adversaries(status) if adv else "")
        + '<h3 id="h3-actors">Threat actors</h3>' + render_actors(status)
        + '<h3 id="h3-stride">STRIDE register</h3>' + coverage_summary_html(status) + render_stride(status, ix)
        + '<h3 id="h3-bugs">Bugs</h3>' + render_bugs(status, ix)
        + '<h3 id="h3-targets">Targets and the threats they trace to</h3>' + render_target_subview(status, ix)
        + "</section>"
    )


# ---------------------------------------------------------------- tab 4

def docs_agree_html(p):
    if p.get("docs_match") is None:
        return '<span class="drift">no docs row</span>'
    if p.get("docs_match"):
        return '<span class="muted">equal</span>'
    return f'<span class="drift">differs</span><div class="mono"><code>{esc(p.get("docs_result_line"))}</code></div>'


def proof_row(status, p):
    failing = ""
    if p.get("failing"):
        failing = ("<ul>" + "".join(f"<li><code>{esc(f)}</code></li>" for f in p["failing"]) + "</ul>"
                   + (f'<div class="muted">{esc(p.get("failure_explanation"))}</div>'
                      if p.get("failure_explanation") else ""))
    hyps = "".join(f'<li><b>{esc(h.get("name"))}</b> <span class="muted">({esc(h.get("kind"))})</span> '
                   f'{esc(h.get("text"))}</li>' for h in p.get("hypotheses") or [])
    stale = ' <span class="stale">STALE</span>' if p.get("stale") else ""
    return (f'<tr id="pr-{esc(p["target"])}"><td class="id">{target_link(p["target"])}</td>'
            f'<td class="mono">{esc(p.get("file"))}<div>{esc(p.get("command"))}</div></td>'
            f'<td><div class="muted">Verus printed:</div><code>{esc(p.get("result_line"))}</code><div class="muted">exit code {esc(p.get("exit_code"))}</div></td>'
            f'<td>{failing or EMPTY}</td>'
            f'<td>{("<details><summary>" + str(len(p.get("hypotheses") or [])) + " listed</summary><ul>" + hyps + "</ul></details>") if hyps else EMPTY}</td>'
            f'<td class="muted">{esc(p.get("mutation_line") or "not recorded")}</td>'
            f'<td class="mono">{esc(p.get("sha12"))}{stale}</td><td>{docs_agree_html(p)}</td></tr>')


def render_verus_runs(status):
    """One row per proof file: the run now, its intentional failing checks, its
    assumptions and mutation-check line, and whether the docs agree."""
    models = status.get("models") or {}
    proofs = status.get("proofs") or []
    v = status.get("verus") or {}
    if models.get("available") is False:
        body = f'<p class="missing">Verus was not run: {esc(models.get("reason"))}</p>'
    else:
        head = ("<tr><th>Target</th><th>Proof file and command</th><th>Result line (Verus output)</th>"
                "<th>Failing checks (intentional)</th><th>Assumptions</th><th>Mutation checks</th>"
                "<th>File hash (12 hex)</th><th>Docs result</th></tr>")
        body = (f'<table class="grid proofs"><thead>{head}</thead><tbody>'
                + "".join(proof_row(status, p) for p in proofs) + "</tbody></table>")
    return (
        '<section class="panel" id="p-verus" data-tab="verus"><h2>Verus runs</h2>'
        '<p class="muted">What Verus reported when this page was generated, one run per proof file '
        f'({esc(v.get("version") or "version unknown")}). The result line is quoted from the Verus '
        'output. A row with 0 errors has no failing check. A row with errors lists each failing check by '
        'function name. Those checks fail on purpose: each one states a rule the code does not follow, '
        'and the failure is the evidence. The number in a result line counts proof items, not threats or '
        'targets. Every proof checks a hand-written model. None checks the code that ships. A file hash '
        'marks STALE when the file changed after the run.</p>'
        + body + "</section>"
    )


# ---------------------------------------------------------------- footer

def render_footer(status):
    pk = ", ".join(f"{p.get('id')} ({p.get('status')})" for p in status.get("packaging_decisions") or [])
    srcs = "".join(f"<li><span class=\"mono\">{esc(s.get('path'))}</span> {esc(s.get('role'))} "
                   f"<span class=\"mono muted\">{esc((s.get('sha256') or '')[:12])}</span>"
                   f"{' baseline ' + esc(s.get('baseline')) if s.get('baseline') else ''}</li>"
                   for s in status.get("sources") or [])
    gl = "".join(f"<dt>{esc(g.get('term'))}</dt><dd>{esc(g.get('text'))}</dd>"
                 for g in status.get("glossary") or [] if isinstance(g, dict))
    rules = "".join(f"<li>{esc(r)}</li>" for r in status.get("page_rules") or [])
    labels = "".join(f"<li><b>{esc(k)}</b>: {esc(v)}</li>" for k, v in (status.get("evidence_labels") or {}).items())
    return (
        f'<footer><p><b>Snapshot:</b> {esc(status.get("snapshot_note"))} Generated {esc(status.get("generated"))} '
        f'at <code>{esc(status.get("repo_sha"))}</code>.</p>'
        + (f'<details><summary>Evidence labels</summary><ul>{labels}</ul></details>' if labels else "")
        + (f'<details><summary>Page rules</summary><ul>{rules}</ul></details>' if rules else "")
        + (f'<details><summary>Glossary</summary><dl class="gloss">{gl}</dl></details>' if gl else "")
        + f'<p class="muted">Packaging decisions: {esc(pk) or "none"}</p>'
        f'<details><summary>Sources read by this run</summary><ul>{srcs}</ul></details></footer>'
    )


# ---------------------------------------------------------------- page

CSS = """
*{box-sizing:border-box}
body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;margin:0;color:#1a1a1a;background:#f6f7f9}
header{background:#0f1b2d;color:#fff;padding:16px 24px}
header h1{margin:0;font-size:18px} header .sub,header .snap{opacity:.8;font-size:12px;margin-top:4px}
.wrap{padding:16px 24px;max-width:1400px;margin:auto}
h2{margin:18px 0 8px} h3{margin:22px 0 8px} h4{margin:14px 0 6px}
.tiles{display:flex;gap:10px;flex-wrap:wrap;margin:8px 0}
.tile{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:10px 14px;min-width:150px}
.tile .num{font-size:18px;font-weight:700} .tile .lbl{font-size:12px;color:#555}
.tile .cmd{font:11px monospace;color:#888;margin-top:3px}
.chip{color:#fff;border-radius:10px;padding:1px 8px;font-size:11px;font-weight:600;white-space:nowrap;display:inline-block;margin:1px 0}
.origin{font-size:11px;border-radius:4px;padding:1px 6px;font-weight:600}
.origin.thr{background:#e7edf5;color:#2f6fb0} .origin.cap{background:#eef3e7;color:#4d7a1a}
.drift{background:#fde8e8;color:#9a3b3b;border-radius:4px;padding:1px 6px;font-weight:700;font-size:11px}
.oos{background:#eee;color:#555;border-radius:4px;padding:1px 6px;font-size:12px}
.outside{background:#e7eef7;color:#2b4a6f;border-radius:4px;padding:1px 6px;font-size:12px;font-weight:600}
.nogap{background:#c62828;color:#fff;border-radius:4px;padding:1px 6px;font-size:12px;font-weight:700}
.nospec{color:#9a3b3b;font-weight:600}
.accepted{background:#efefef;color:#555;border:1px solid #d6d6d6;border-radius:4px;padding:0 6px;font-size:12px}
.catreason{color:#444;font-size:12px}
.covsum{max-width:900px} table.covtab td,table.covtab th{overflow-wrap:break-word}
table.covtab .num{text-align:right;font-weight:700;white-space:nowrap} table.covtab td.st{font-weight:600}
table.covtab tr.gaprow td{background:#fdecea;font-weight:700} table.covtab tr.gaprow td:first-child{border-left:4px solid #c62828}
table.covtab tr.total td{border-top:2px solid #cdd3db;font-weight:700}
@media (max-width:600px){table.covtab td,table.covtab th{padding:5px 6px;font-size:12px;hyphens:auto}}
.missing{background:#fff4e5;border:1px solid #f0c36d;padding:6px 10px;border-radius:6px}
.muted{color:#777;font-size:12px} .mono{font:11px monospace;color:#555;word-break:break-word}
.rel{font-size:11px;background:#eef0f3;border-radius:4px;padding:0 5px}
table.grid{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e5ea;margin:6px 0}
table.grid th,table.grid td{text-align:left;padding:7px 9px;border-bottom:1px solid #eef0f3;vertical-align:top}
table.grid th{background:#f0f2f5;font-size:12px;color:#555}
table.targets{table-layout:fixed;word-break:break-word}
table.targets .chip{white-space:normal;border-radius:8px}
table.targets th:nth-child(1){width:4%} table.targets th:nth-child(2){width:17%} table.targets th:nth-child(3){width:10%}
table.targets th:nth-child(4){width:15%} table.targets th:nth-child(5){width:11%} table.targets th:nth-child(6){width:14%}
table.targets th:nth-child(7){width:5%} table.targets th:nth-child(8){width:12%} table.targets th:nth-child(9){width:4%}
table.targets th:nth-child(10){width:8%}
table.ladder td.num{text-align:right;font-weight:700;white-space:nowrap} table.ladder td.zero{color:#999;font-weight:400}
td.id{font-weight:700;white-space:nowrap} td.score{text-align:right} td.desc{min-width:220px}
.part{margin-bottom:6px} tr.det td{background:#fafbfc;padding:2px 9px}
table.kv{border-collapse:collapse;width:100%} table.kv th{text-align:left;width:190px;font-size:12px;color:#555;vertical-align:top;padding:3px 6px}
table.kv td{padding:3px 6px;vertical-align:top} table.kv ul{margin:0;padding-left:18px}
.bar{margin:10px 0;display:flex;gap:8px;align-items:center;flex-wrap:wrap}
button{border:1px solid #cdd3db;background:#fff;border-radius:6px;padding:4px 10px;cursor:pointer;font-size:12px}
button.active{background:#0f1b2d;color:#fff;border-color:#0f1b2d}
.tabbar{display:flex;gap:6px;align-items:center;margin:10px 0;flex-wrap:wrap}
.tabbar button{font-size:14px;padding:6px 14px}
#selchip{display:none;margin-left:12px;background:#fff3e0;border:1px solid #e8590c;border-radius:12px;padding:2px 10px}
a.tag{display:inline-block;font:11px monospace;background:#eef2f7;border:1px solid #d5dde8;border-radius:4px;padding:0 5px;margin:1px 0;color:#24466b;text-decoration:none}
a.tag.cur,a.tn.cur{background:#fff3e0;border-color:#e8590c;color:#a33c00;font-weight:700}
a.xl{color:#1c5fa8}
.warnbar{background:#fff4e5;border:1px solid #f0c36d;border-radius:8px;padding:8px 12px;margin:6px 0}
.warnbar summary{font-weight:700;cursor:pointer} .warnbar li.ck-fail{color:#9a3b3b}
.card{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:8px 12px;margin:8px 0}
.card h4{margin:2px 0 6px} .link{margin:2px 0 6px}
.c2{display:flex;gap:16px;align-items:flex-start} .treebox{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:8px 12px;min-width:280px}
.specs{flex:1;min-width:0} .spec{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:8px 12px;margin-bottom:10px}
.agentnote{font-size:12px;color:#8a6d1f;background:#fbf6e6;border-radius:4px;padding:2px 6px;display:inline-block}
ul.tree{list-style:none;padding-left:14px;margin:2px 0} ul.tree ul{list-style:none;padding-left:16px}
a.tn{text-decoration:none;color:#1a1a1a;border:1px solid transparent;border-radius:4px;padding:0 4px}
.diag{background:#fff;border:1px solid #e2e5ea;border-radius:8px;padding:8px 12px;margin:10px 0;overflow-x:auto}
pre.mermaid{display:none;background:#fff;margin:0}
pre.mmd-src{white-space:pre-wrap;font:11px monospace;background:#f6f7f9;padding:8px;border-radius:6px}
.mmd-err{color:#9a3b3b;white-space:pre-wrap}
.crategrp{display:none;border-left:3px solid #e8590c;padding-left:8px} .crategrp h4{color:#a33c00}
.empty{display:none} .hint{display:none} .filtnote{font-size:12px;color:#a33c00}
footer{padding:16px 24px;max-width:1400px;margin:auto;color:#333}
.flash{outline:3px solid #e8590c}
.selnode rect,.selnode polygon,.selnode path,.selnode circle{stroke:#e8590c!important;stroke-width:4px!important}
.js .panel{display:none} .js .panel.active{display:block}
.js pre.mermaid{display:block} .js pre.mmd-src{display:none} .js pre.mmd-src.show{display:block}
.js .spec{display:none} .js .spec.cur{display:block} .js .hint.on{display:block}
.js .hid{display:none} .js .moddiag{display:none} .js .moddiag.on{display:block}
.js .crategrp.on{display:block} .js .empty.on{display:block}
html:not(.js) .tabbar{display:none}
.scope{margin-top:8px;font-weight:600;background:#1c2d47;border-radius:6px;padding:6px 10px;display:inline-block}
.tile.wide{min-width:240px} .tile .lvl div{margin:2px 0} .tile .lvl b{margin-left:4px}
.plain{font-weight:400;color:#333;white-space:normal;min-width:180px}
.card2{background:#fafbfc;border:1px solid #e2e5ea;border-radius:8px;padding:6px 10px;margin:6px 0}
.ctitle{font-weight:700;margin-bottom:4px}
.prov{background:#fff3e0;color:#a33c00;border:1px solid #e8590c;border-radius:4px;padding:0 5px;font-size:11px;font-weight:700}
.risk{border-radius:4px;padding:1px 6px;font-size:12px;font-weight:700;background:#eee;color:#444}
.risk-High{background:#fde8e8;color:#9a3b3b} .risk-Medium{background:#fff4e5;color:#8a6d1f} .risk-Low{background:#e7eef7;color:#2b4a6f}
.cov-ok{background:#e7eef7;color:#1f4f86;border-radius:4px;padding:1px 6px;font-size:12px;font-weight:600}
.cov-part{background:#fff4e5;color:#8a6d1f;border-radius:4px;padding:1px 6px;font-size:12px;font-weight:600}
.cov-none{background:#efefef;color:#555;border:1px solid #d6d6d6;border-radius:4px;padding:0 6px;font-size:12px}
.failmark{background:#fff4e5;color:#8a6d1f;border:1px solid #f0c36d;border-radius:4px;padding:0 6px;font-size:11px}
.stale{background:#c62828;color:#fff;border-radius:4px;padding:1px 6px;font-size:11px;font-weight:700}
.bug-open{background:#fde8e8;color:#9a3b3b;border-radius:4px;padding:1px 6px;font-weight:700;font-size:12px}
.bug-fixed{background:#efefef;color:#555;border-radius:4px;padding:1px 6px;font-size:12px}
dl.gloss dt{font-weight:700;margin-top:6px} dl.gloss dd{margin:0 0 0 14px}
"""

JS = r"""
(function(){
'use strict';
var S=JSON.parse(document.getElementById('status').textContent);
var root=document.documentElement; root.classList.add('js');
var comps={}; (S.components||[]).forEach(function(c){comps[c.id]=c;});
var tbs={}; (S.trust_boundaries||[]).forEach(function(b){tbs[b.id]=b;});
var TABS=['targets','components','threats','verus'], ORIGINS=['all','threat','capability'];
var cur={tab:'targets',component:'',origin:'all'}, pendingReveal=null;
function $$(q,el){return Array.prototype.slice.call((el||document).querySelectorAll(q));}
function nodeId(id){return id.split('::').join('__').split('-').join('_');}
function enc(x){return encodeURIComponent(x).replace(/%3A/g,':');}
function parse(){
  var h=location.hash.slice(1); if(h.indexOf('=')<0) return null;
  var p={}; h.split('&').forEach(function(kv){var i=kv.indexOf('='); if(i>0) p[kv.slice(0,i)]=decodeURIComponent(kv.slice(i+1));});
  return {tab:TABS.indexOf(p.tab)>=0?p.tab:'targets', component:comps[p.component]?p.component:'',
          origin:ORIGINS.indexOf(p.origin)>=0?p.origin:'all'};
}
function hashOf(s){var h='#tab='+s.tab; if(s.component) h+='&component='+enc(s.component); if(s.origin!=='all') h+='&origin='+s.origin; return h;}
function setState(ch){var s={tab:cur.tab,component:cur.component,origin:cur.origin}; for(var k in ch) s[k]=ch[k];
  var h=hashOf(s); if(location.hash===h) apply(s); else location.hash=h;}
function matches(sel,list){return list.some(function(c){return c===sel||c.indexOf(sel+'::')===0;});}
function ancestorTagged(sel,list){return list.some(function(c){return sel.indexOf(c+'::')===0;});}
function list(el,attr){var v=el.getAttribute(attr); return v?v.split(' '):[];}
function selBoundaries(sel){
  var c=comps[sel]; if(!c||c.kind!=='external') return [];
  var out=[]; ((c.spec||{}).trusts||[]).forEach(function(b){out.push(b); ((tbs[b]||{}).maps_to||[]).forEach(function(m){out.push(m);});});
  return out;
}
function apply(s){
  cur=s; var sel=s.component;
  $$('.panel').forEach(function(p){p.classList.toggle('active',p.getAttribute('data-tab')===s.tab);});
  $$('.tabbar button[data-tab]').forEach(function(b){b.classList.toggle('active',b.getAttribute('data-tab')===s.tab);});
  $$('button[data-origin]').forEach(function(b){b.classList.toggle('active',b.getAttribute('data-origin')===s.origin);});
  var chipEl=document.getElementById('selchip'); chipEl.style.display=sel?'inline-block':'none';
  document.getElementById('selname').textContent=sel;
  $$('a.tag,a.tn').forEach(function(a){a.classList.toggle('cur',!!sel&&a.getAttribute('data-sel')===sel);});
  // Tab 1
  var shown=0,total=0;
  $$('#p-targets tr.trow').forEach(function(r){
    total++; var ok=(s.origin==='all'||r.getAttribute('data-origin')===s.origin)&&(!sel||matches(sel,list(r,'data-comps')));
    if(ok) shown++; r.classList.toggle('hid',!ok);
    var d=document.querySelector('#p-targets tr.det[data-for="'+r.id.slice(2)+'"]'); if(d) d.classList.toggle('hid',!ok);
  });
  $$('#p-targets .filtnote').forEach(function(n){n.textContent=(sel||s.origin!=='all')?('Showing '+shown+' of '+total+' targets'+(sel?' for '+sel+' (and its modules)':'')):'';});
  // Tab 2
  $$('.spec').forEach(function(p){p.classList.toggle('cur',p.getAttribute('data-comp')===sel);});
  $$('.hint').forEach(function(h){h.classList.toggle('on',!sel);});
  if(sel){var a=document.querySelector('a.tn[data-sel="'+CSS.escape(sel)+'"]'); var d=a&&a.parentElement;
    while(d){ if(d.tagName==='DETAILS') d.open=true; d=d.parentElement; } }
  $$('.moddiag').forEach(function(m){var c=m.getAttribute('data-crate'); m.classList.toggle('on',!!sel&&(sel===c||sel.indexOf(c+'::')===0));});
  // Tab 3
  var tbsSel=sel?selBoundaries(sel):[], isModule=sel&&sel.indexOf('::')>0;
  $$('#p-threats .fsec').forEach(function(sec){
    var home=sec.querySelector('.home'), ch=sec.querySelector('.cratehome');
    var items=$$('.fi',sec).sort(function(a,b){return (+a.getAttribute('data-ord'))-(+b.getAttribute('data-ord'));});
    var n=0,nc=0;
    items.forEach(function(it){
      var cl=list(it,'data-comps'), st='show';
      if(sel){
        if(matches(sel,cl)||list(it,'data-tbs').some(function(b){return tbsSel.indexOf(b)>=0;})) st='show';
        else if(isModule&&ancestorTagged(sel,cl)) st='crate'; else st='hide';
      }
      it.classList.toggle('hid',st==='hide');
      (st==='crate'?ch:home).appendChild(it);
      if(st==='show') n++; if(st==='crate') nc++;
    });
    sec.querySelector('.crategrp').classList.toggle('on',nc>0);
    sec.querySelector('.empty').classList.toggle('on',!!sel&&n===0&&nc===0);
  });
  $$('#p-threats .filtnote').forEach(function(n){n.textContent=sel?('Filtered to '+sel+' and its modules.'):'';});
  renderVisible();
  if(pendingReveal){var id=pendingReveal; pendingReveal=null; reveal(id);}
}
function reveal(id){
  var el=document.getElementById(id); if(!el) return;
  if(el.classList.contains('trow')){var d=document.getElementById('td-'+id.slice(2)); if(d) d.open=true;}
  if(el.tagName==='DETAILS') el.open=true;
  var p=el.parentElement; while(p){ if(p.tagName==='DETAILS') p.open=true; p=p.parentElement; }
  el.scrollIntoView({block:'center'}); el.classList.add('flash'); setTimeout(function(){el.classList.remove('flash');},1500);
}
function gotoId(id){
  var el=document.getElementById(id); if(!el) return;
  var panel=el.closest('.panel'); var ch={}; if(panel) ch.tab=panel.getAttribute('data-tab');
  if(el.classList.contains('hid')){ch.component=''; ch.origin='all';}
  pendingReveal=id; setState(ch);
}
document.addEventListener('click',function(ev){
  var t=ev.target.closest('a[data-sel],a.xl,button[data-tab],button[data-origin],#selclear,.subnav a'); if(!t) return;
  if(t.id==='selclear'){setState({component:''}); return;}
  if(t.hasAttribute('data-tab')){setState({tab:t.getAttribute('data-tab')}); return;}
  if(t.hasAttribute('data-origin')){setState({origin:t.getAttribute('data-origin')}); return;}
  ev.preventDefault();
  if(t.hasAttribute('data-sel')){setState({component:t.getAttribute('data-sel')}); return;}
  gotoId(t.getAttribute('href').slice(1));
});
window.addEventListener('hashchange',function(){var s=parse(); if(s) apply(s); else if(location.hash) gotoId(location.hash.slice(1));});
// Mermaid: rendered only when its diagram is visible, one diagram at a time.
var mm=window.mermaid, busy=false;
if(mm){ try{ mm.initialize({startOnLoad:false,securityLevel:'strict'}); }catch(e){ mm=null; } }
function showSrc(p,msg){
  if(msg){p.classList.add('mmd-err'); p.textContent=msg;}
  var s=p.nextElementSibling; if(s&&s.classList.contains('mmd-src')) s.classList.add('show');
}
function renderVisible(){
  if(!mm){$$('pre.mermaid').forEach(function(p){showSrc(p,p.hasAttribute('data-done')?null:'Mermaid did not load; the diagram source is shown below.'); p.setAttribute('data-done','1');}); return;}
  if(busy) return;
  var pending=$$('pre.mermaid:not([data-done])').filter(function(p){return p.offsetParent!==null;});
  if(!pending.length){highlight(); return;}
  busy=true;
  (async function(){
    for(var i=0;i<pending.length;i++){
      var p=pending[i]; p.setAttribute('data-done','1');
      try{ await mm.run({nodes:[p],suppressErrors:false}); wire(p); }
      catch(e){ showSrc(p,'Diagram render error: '+((e&&e.message)||e)); }
    }
    busy=false; renderVisible();
  })();
}
function wire(p){
  var d=(S.diagrams||{})[p.getAttribute('data-key')]||{}, by={}, gates={};
  (d.nodes||[]).forEach(function(n){by[n.node]=n;}); (d.gates||[]).forEach(function(g){gates[g.token]=g;});
  var svg=p.querySelector('svg'); if(!svg) return;
  $$('g.node[id],g.cluster[id]',svg).forEach(function(g){
    var id=g.id; if(svg.id&&id.indexOf(svg.id+'-')===0) id=id.slice(svg.id.length+1);
    if(g.classList.contains('node')) id=id.replace(/^flowchart-/,'').replace(/-\d+$/,'');
    g.setAttribute('data-nodename',id);
    var n=by[id]; if(!n) return;
    var act=null;
    if(n.component&&comps[n.component]) act=function(){setState({component:n.component});};
    else if(n.gate&&gates[n.gate]) act=function(){gotoId('t-'+gates[n.gate].target);};
    else if(n.target) act=function(){gotoId('t-'+n.target);};
    if(act){g.style.cursor='pointer'; g.addEventListener('click',function(ev){ev.stopPropagation(); act();});}
  });
}
function highlight(){
  $$('.selnode').forEach(function(g){g.classList.remove('selnode');});
  var sel=cur.component; if(!sel) return;
  $$('pre.mermaid svg').forEach(function(svg){
    var id=sel;
    while(id){
      var hits=$$('[data-nodename="'+nodeId(id)+'"]',svg);
      if(hits.length){hits.forEach(function(h){h.classList.add('selnode');}); break;}
      var i=id.lastIndexOf('::'); id=i>0?id.slice(0,i):'';
    }
  });
}
var s0=parse(); apply(s0||cur);
if(!s0&&location.hash) gotoId(location.hash.slice(1));
})();
"""


def render_html(status, vendor_dir=VENDOR_DIR):
    js, licence, version, sha = load_mermaid(vendor_dir)
    ix = Index(status)
    body = (render_header(status) + render_targets(status, ix) + render_components(status, ix)
            + render_threats(status, ix) + render_verus_runs(status) + "</div>" + render_footer(status))
    licence_comment = licence.replace("--", "- -")
    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{esc(status.get('profile'))} verification dashboard</title>"
        f"<style>{CSS}</style></head><body>{body}"
        f'<script type="application/json" id="status">{embed_json(status)}</script>'
        f"{MERMAID_MARK} {esc(version)} (sha256 {esc(sha)}), vendored; its licence:\n{licence_comment}\n-->"
        f"<script>{js}</script>"
        f"<script>{JS}</script></body></html>\n"
    )
    bad = offline_violations(page)
    if bad:
        raise RenderError("offline guard: the page outside the vendored Mermaid block contains "
                          + ", ".join(bad))
    return page
