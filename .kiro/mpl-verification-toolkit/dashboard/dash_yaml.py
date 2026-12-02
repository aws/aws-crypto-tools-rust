"""YAML helpers for the dashboard generator.

Every YAML document is loaded with yaml.safe_load only (never yaml.load).
"""
import os
import re

import yaml

FENCE_RE = re.compile(r"^```yaml\s*$(.*?)^```\s*$", re.M | re.S)
REC_START_RE = re.compile(r"^recommendation:\s*$")


def safe_load_text(text):
    """Parse one YAML document with yaml.safe_load."""
    return yaml.safe_load(text)


def load_yaml_file(path):
    """Parse a YAML file with yaml.safe_load."""
    with open(path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def id_mapper(yaml_id_format, target_format):
    """Return a function mapping a recommendations-YAML id to a target id.

    Both formats come from the profile `ids` block: a run of `N` is the number,
    any digits written right before it are part of the zero-padded width.
    Example from the ESDK profile: yaml_id_format "VR-2026-NNN" and
    target_format "VR-0NN" map VR-2026-001 to VR-001.
    An id that does not match the YAML format is returned unchanged.

    A format that contains `<id>` is a prefix/suffix rule: the text around `<id>`
    is stripped from the YAML id and the rest is put into the target format at
    `<id>` (an empty target format keeps the rest). MPL example: yaml_id_format
    "VR-2026-<id>" and target_format "<id>" map VR-2026-T01 to T01.
    """
    if "<id>" in (yaml_id_format or ""):
        pre, _, post = yaml_id_format.partition("<id>")
        tfmt = target_format or "<id>"

        def strip_mapper(raw):
            raw = str(raw)
            if not (raw.startswith(pre) and raw.endswith(post)) or len(raw) <= len(pre) + len(post):
                return raw
            return tfmt.replace("<id>", raw[len(pre):len(raw) - len(post)])

        return strip_mapper
    ym = re.match(r"^(.*?)(N+)$", yaml_id_format or "")
    tm = re.match(r"^(.*?)([0-9]*N+)$", target_format or "")
    if not ym or not tm:
        return lambda x: x
    yaml_re = re.compile("^" + re.escape(ym.group(1)) + r"(\d+)$")
    prefix, width = tm.group(1), len(tm.group(2))

    def mapper(raw):
        m = yaml_re.match(str(raw))
        if not m:
            return str(raw)
        return f"{prefix}{int(m.group(1)):0{width}d}"

    return mapper


def split_recommendation_chunks(fence_text):
    """Split a fence at every line `recommendation:` (one YAML document each)."""
    chunks, current = [], None
    for line in fence_text.splitlines(keepends=True):
        if REC_START_RE.match(line):
            if current is not None:
                chunks.append("".join(current))
            current = [line]
        elif current is not None:
            current.append(line)
    if current is not None:
        chunks.append("".join(current))
    return chunks


def load_recommendations(md_paths, yaml_id_format="", target_format=""):
    """Read every `recommendation:` document in the ```yaml fences of one or more docs.

    The docs repeat the top-level key `recommendation:`, so each document is
    parsed on its own. Returns (by_target_id, errors): by_target_id maps the
    target id (yaml id mapped to the target format) to the recommendation dict,
    with the original id kept as `yaml_id` and the doc as `yaml_doc`; errors
    lists unparsable chunks (each with the doc name). A target id found in two
    docs is reported in errors and the first one is kept.
    """
    if isinstance(md_paths, str):
        md_paths = [md_paths]
    mapper = id_mapper(yaml_id_format, target_format)
    out, errors = {}, []
    for md_path in md_paths:
        name = os.path.basename(md_path)
        with open(md_path, encoding="utf-8") as f:
            text = f.read()
        for fence in FENCE_RE.finditer(text):
            for chunk in split_recommendation_chunks(fence.group(1)):
                try:
                    doc = yaml.safe_load(chunk)
                except yaml.YAMLError as e:
                    head = next((ln.strip() for ln in chunk.splitlines()[1:] if ln.strip()), "")
                    errors.append(f"unparsable recommendation chunk in {name} "
                                  f"(near {head[:40]!r}): {str(e).splitlines()[0]}")
                    continue
                rec = doc.get("recommendation") if isinstance(doc, dict) else None
                if not isinstance(rec, dict) or "id" not in rec:
                    errors.append(f"recommendation chunk without an id in {name}")
                    continue
                tid = mapper(rec["id"])
                if tid in out:
                    errors.append(f"{tid} appears in {out[tid]['yaml_doc']} and {name}; first one kept")
                    continue
                rec = dict(rec)
                rec["yaml_id"] = str(rec["id"])
                rec["yaml_doc"] = name
                out[tid] = rec
    return out, errors
