"""Placeholder renderer: a minimal self-contained HTML page with the counts
and the drift checks. The three-tab renderer replaces this module.
It reads only the status dict and escapes every value.
"""
import html


def esc(value):
    return html.escape("" if value is None else str(value))


def render_html(status):
    tiles = []
    for c in status.get("counts") or []:
        if c.get("available") is False:
            num = "unavailable"
            sub = c.get("reason")
        else:
            num = f"{c['verified']} verified, {c['errors']} errors"
            sub = f"{c['cmd']} · log line {c['line_index']}"
        tiles.append(f"<li><b>{esc(c.get('crate'))}</b> [{esc(c.get('feature_args') or 'default')}]: "
                     f"{esc(num)} <small>({esc(sub)})</small></li>")
    m = status.get("models") or {}
    if m.get("available") is False:
        tiles.append(f"<li><b>models</b>: unavailable <small>({esc(m.get('reason'))})</small></li>")
    else:
        tiles.append(f"<li><b>models</b> ({esc(m.get('files'))} files): {esc(m.get('verified'))} verified, "
                     f"{esc(m.get('errors'))} errors <small>({esc(m.get('cmd'))})</small></li>")
    checks = []
    for ch in status.get("checks") or []:
        lines = "".join(f"<li>{esc(d)}</li>" for d in ch.get("detail") or [])
        checks.append(f"<li><b>{esc(ch['id'])}</b>: {esc(ch['status'])}<ul>{lines}</ul></li>")
    return (
        "<!doctype html><html lang=en><meta charset=utf-8>"
        f"<title>{esc(status.get('profile'))} verification dashboard (placeholder)</title>"
        f"<h1>{esc(status.get('profile'))} verification dashboard (placeholder)</h1>"
        f"<p>Generated {esc(status.get('generated'))} at {esc(status.get('repo_sha'))}. "
        f"{esc(status.get('snapshot_note'))}</p>"
        f"<h2>Counts</h2><ul>{''.join(tiles)}</ul>"
        f"<h2>Checks</h2><ul>{''.join(checks)}</ul></html>\n"
    )
