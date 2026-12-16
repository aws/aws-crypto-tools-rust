# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Say where each finding is: in the Rust source, in the model, and in config.toml.

`annotate` adds three optional fields to each finding:
- `source`: the repo file and lines declaring the Rust item the finding is
  about, from the `span` rust_surface.py records. When the item is missing
  (such as a getter that doesn't exist), the type it belongs on.
- `model`: the model shape's Smithy text, cut down to the member the finding
  names, and the model file that declares it.
- `documented`: the explanation fields of the config.toml deviation that
  accepted the finding.
"""

import os
import re

from model import POLY, PRELUDE, name_of, short

# config.toml deviation keys that explain an accepted finding.
DOCUMENTED_KEYS = ("reason", "what_differs", "justification", "later", "later_why", "example_strict",
                   "example_ours")

# A Smithy IDL shape statement: `structure Foo {`, `@aws.polymorph#reference(..) structure Foo`.
SMITHY_SHAPE = re.compile(r"^\s*(?:@\S+\s+)*(structure|union|enum|intEnum|string|blob|boolean|integer|long|"
                          r"list|map|service|resource|operation|timestamp|double|float|byte|short|document)"
                          r"\s+(\w+)\b")
SMITHY_NAMESPACE = re.compile(r"^\s*namespace\s+([\w.]+)")


def find_type(f, surfaces):
    """(type record, is_trait) for the Rust type a finding is about, or (None, False).

    Prefers the type named `rust_type` in the finding's crates, at the `where`
    path when that path has that name; else the type at `where`.
    """
    crates = list(getattr(f, "crates", None) or surfaces)
    hits = []
    for c in crates:
        s = surfaces.get(c, {})
        for table, is_trait in (("types", False), ("traits", True)):
            for path, t in s.get(table, {}).items():
                if f.rust_type and t["name"] == f.rust_type:
                    hits.append((path == f.where or f.where in t["paths"], t, is_trait))
    if hits:
        hits.sort(key=lambda h: not h[0])
        return hits[0][1], hits[0][2]
    for c in crates:
        s = surfaces.get(c, {})
        for table, is_trait in (("types", False), ("traits", True)):
            if f.where in s.get(table, {}):
                return s[table][f.where], is_trait
    return None, False


def source_of(f, surfaces):
    """The span of the Rust item a finding is about, falling back to its type's span."""
    for c in list(getattr(f, "crates", None) or surfaces):
        fn = surfaces.get(c, {}).get("functions", {}).get(f.subject)
        if fn and fn.get("span"):
            return fn["span"]
    t, _ = find_type(f, surfaces)
    if t is None:
        return None
    m = f.rust_member
    if m:
        for x in t.get("methods", []) + t.get("variants", []):
            if x["name"] == m and x.get("span"):
                return x["span"]
        if (t.get("field_spans") or {}).get(m):
            return t["field_spans"][m]
    return t.get("span")


def model_ref(f, by_short):
    """(full shape id, member name or None) a model finding names, or (None, None).

    A finding's subject is `<short shape id>[$member][#rust setter]`;
    `by_short` maps each short shape id to its full id.
    """
    if f.check.startswith("lint."):
        return None, None
    ns, _, rest = f.subject.partition("#")
    name, _, member = rest.split("#", 1)[0].partition("$")
    sid = by_short.get(f"{ns}#{name}")
    return (sid, member or None) if sid else (None, None)


def target_name(model, sid):
    return name_of(sid) if not sid.startswith(PRELUDE) else sid[len(PRELUDE):]


def shape_text(model, sid, member=None, limit=6):
    """The shape as short Smithy text: only `member` when given, else up to `limit` members."""
    s = model.get(sid)
    kind = s["type"]
    name = name_of(sid)
    if kind in ("structure", "union"):
        mems = model.members(sid)
        names = [member] if member in mems else list(mems)[:limit]
        lines = []
        for n in names:
            req = "@required " if PRELUDE + "required" in mems[n].get("traits", {}) else ""
            lines.append(f"  {req}{n}: {target_name(model, mems[n]['target'])}")
        if member is None and len(mems) > limit:
            lines.append("  ...")
        head = kind
        if POLY + "reference" in model.traits(sid):
            head = "@aws.polymorph#reference structure"
        return f"{head} {name} {{\n" + "\n".join(lines) + "\n}"
    if model.kind(sid) == "enum":
        vals = model.enum_values(sid)
        shown = [member] if member in vals else vals[:limit]
        more = ["  ..."] if member not in vals and len(vals) > limit else []
        return f"enum {name} {{\n" + "\n".join(f"  {v}" for v in shown + more) + "\n}"
    if kind == "operation":
        lines = [f"  {k}: {target_name(model, s[k]['target'])}" for k in ("input", "output") if k in s]
        return f"operation {name} {{\n" + "\n".join(lines) + "\n}"
    if kind in ("service", "resource"):
        ops = [name_of(o["target"]) for o in s.get("operations", [])]
        shown = ops[:limit] + (["..."] if len(ops) > limit else [])
        return f"{kind} {name} {{\n  operations: [{', '.join(shown)}]\n}}"
    return f"{kind} {name}"


class ModelFiles:
    """Which model file declares each shape: `full shape id -> (repo, ref, path, line)`."""

    def __init__(self, sources):
        """`sources`: [(repo url, ref, checkout dir, [paths from config])]."""
        self.where, self.lines = {}, {}
        for repo, ref, d, paths in sources:
            for p in paths:
                full = os.path.join(d, p)
                files = [full] if os.path.isfile(full) else sorted(
                    os.path.join(r, n) for r, _, ns in os.walk(full) for n in ns
                    if n.endswith((".smithy", ".json")))
                for path in files:
                    self.index(repo, ref, os.path.relpath(path, d), path)

    def index(self, repo, ref, rel, path):
        try:
            with open(path, encoding="utf-8") as fh:
                lines = fh.read().splitlines()
        except (OSError, UnicodeDecodeError):
            return
        self.lines[rel] = lines
        ns = None
        for i, line in enumerate(lines, 1):
            if rel.endswith(".json"):
                # A JSON AST file names each shape as a top-level key: `"ns#Name": {`.
                m = re.match(r'^ {8}"([\w.]+#\w+)":\s*\{', line)
                if m:
                    self.where.setdefault(m.group(1), (repo, ref, rel, i))
                continue
            m = SMITHY_NAMESPACE.match(line)
            if m:
                ns = m.group(1)
                continue
            m = SMITHY_SHAPE.match(line)
            if m and ns:
                self.where.setdefault(f"{ns}#{m.group(2)}", (repo, ref, rel, i))

    def model_field(self, model, sid, member):
        out = {"shape": shape_text(model, sid, member)}
        hit = self.where.get(sid)
        if hit:
            out.update(repo=hit[0], ref=hit[1], file=hit[2], line=self.member_line(hit[2], hit[3], member))
        return out

    def member_line(self, rel, line, member):
        """The line declaring `member` inside the Smithy shape at `line`, else `line`."""
        if not member or not rel.endswith(".smithy"):
            return line
        lines = self.lines[rel]
        for i in range(line, len(lines)):
            if re.match(r"^}", lines[i]):
                break
            if re.match(rf"^\s*{re.escape(member)}\s*[:=(]", lines[i]) or lines[i].strip() == member:
                return i + 1
        return line


def documented(f, deviations):
    """The explanation fields of the deviation that accepted `f`, or None."""
    if not f.deviation:
        return None
    d = next((d for d in deviations if d["id"] == f.deviation), None)
    if d is None:
        return None
    return {k: d[k] for k in DOCUMENTED_KEYS if d.get(k)}


def annotate(findings, surfaces, model, files, deviations):
    """Set `source`, `model` and `documented` on each finding that has them."""
    by_short = {short(sid): sid for sid in model.shapes}
    for f in findings:
        src = source_of(f, surfaces)
        if src:
            f.source = src
        sid, member = model_ref(f, by_short)
        if sid:
            f.model = files.model_field(model, sid, member)
        doc = documented(f, deviations)
        if doc:
            f.documented = doc
