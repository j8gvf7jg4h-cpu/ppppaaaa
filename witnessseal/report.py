"""User-controlled incident chronology and export (Markdown / HTML).

The report is written for an authorised reviewer (the user, a trusted contact
or a reviewer the user chooses).  It states plainly what it is — a record the
user controls — and does not claim automatic legal admissibility.
"""

from __future__ import annotations

import html as html_lib
import json

from .util import iso_local, short_hash

DISCLAIMER = (
    "This is a user-controlled incident chronology exported from WitnessSeal for authorised review. "
    "It records what the app observed, what the user did, and what was shared with whom. It is not a "
    "legal certification and does not claim automatic admissibility in any proceeding; whether it is "
    "accepted as evidence is for a court or authority to decide. It contains no finding that an "
    "offence occurred and names no other person."
)

STATUS_LABELS = {
    "ARMED": "Armed — grace window running",
    "ALERT_QUEUED": "Alert queued (offline)",
    "ALERT_DISPATCHED": "Alert dispatched",
    "ACKNOWLEDGED": "Acknowledged by a recipient",
    "CANCELLED_FALSE_ALARM": "Cancelled — false alarm",
    "CLOSED": "Closed",
}


def build_incident_report(
    *,
    incident: dict,
    events: list[dict],
    records: list[dict],
    verification: dict,
    proof: dict | None,
    access_log: list[dict],
    generated_at: float,
) -> dict:
    inc = dict(incident)
    recs = [dict(r) for r in records]
    return {
        "title": f"WitnessSeal incident record — {inc.get('ref', inc['incident_id'])}",
        "incident": inc,
        "status_label": STATUS_LABELS.get(inc.get("status", ""), inc.get("status", "")),
        "generated_at": generated_at,
        "generated_at_text": iso_local(generated_at),
        "disclaimer": DISCLAIMER,
        "chronology": [
            {"n": i + 1, "time": iso_local(e["ts"]), "ts": e["ts"], "type": e["type"], "detail": e.get("detail", "")}
            for i, e in enumerate(events)
        ],
        "evidence": [
            {
                "seq": r["seq"],
                "kind": r["kind"],
                "time": iso_local(r["created_at"]),
                "record_hash": r["record_hash"],
                "record_hash_short": r["record_hash_short"],
                "meta": r.get("meta", {}),
            }
            for r in recs
        ],
        "verification": verification,
        "merkle_proof_example": proof,
        "access_log": access_log,
    }


def report_to_markdown(rep: dict) -> str:
    inc = rep["incident"]
    lines = [f"# {rep['title']}", "", f"Generated: {rep['generated_at_text']}", "", f"**Status:** {rep['status_label']}", ""]
    lines += ["> " + rep["disclaimer"].replace("\n", " "), ""]
    lines += ["## Incident", "", "| Field | Value |", "|---|---|"]
    lines.append(f"| Reference | {inc.get('ref', '')} |")
    lines.append(f"| Opened | {iso_local(inc.get('opened_at', 0))} |")
    lines.append(f"| Activation method | {inc.get('method_label', inc.get('method', ''))} |")
    lines.append(f"| Grace window | {inc.get('grace_s', '')} s |")
    if inc.get("assessment"):
        a = inc["assessment"]
        lines.append(f"| Contextual assessment | probability {a.get('probability')} · {a.get('band')} |")
    lines += ["", "## Chronology", "", "| # | Time | Event | Detail |", "|---|---|---|---|"]
    for c in rep["chronology"]:
        lines.append(f"| {c['n']} | {c['time']} | {c['type']} | {str(c['detail']).replace('|', '/')} |")
    lines += ["", "## Sealed evidence records", "", "| Seq | Kind | Time | Record hash |", "|---|---|---|---|"]
    for e in rep["evidence"]:
        lines.append(f"| {e['seq']} | {e['kind']} | {e['time']} | `{e['record_hash_short']}…` |")
    v = rep["verification"]
    lines += ["", "## Integrity verification", ""]
    lines.append(f"- Chain valid: **{'yes' if v['ok'] else 'NO'}** ({v['n_records']} records, {v['n_anchors']} signed checkpoints)")
    lines.append(f"- Chain head: `{v['head_hash']}`")
    lines.append(f"- Merkle root: `{v['merkle_root']}`")
    if rep.get("merkle_proof_example"):
        p = rep["merkle_proof_example"]
        lines.append(f"- Inclusion proof for record {p['seq']} verified against root: **{'yes' if p.get('verified') else 'NO'}**")
    if v["problems"]:
        lines.append(f"- Problems: {json.dumps(v['problems'][:5])}")
    lines += ["", "## Access log (recent)", "", "| # | Time | Actor | Action | Allowed |", "|---|---|---|---|---|"]
    for a in rep["access_log"]:
        lines.append(f"| {a['n']} | {a['time']} | {a['actor']} | {a['action']} | {'yes' if a['allowed'] else 'no'} |")
    lines.append("")
    return "\n".join(lines)


def report_to_html(rep: dict) -> str:
    esc = html_lib.escape
    inc = rep["incident"]
    v = rep["verification"]
    rows_chr = "".join(
        f"<tr><td>{c['n']}</td><td class='mono'>{esc(c['time'])}</td><td>{esc(c['type'])}</td><td>{esc(str(c['detail']))}</td></tr>"
        for c in rep["chronology"]
    )
    rows_ev = "".join(
        f"<tr><td>{e['seq']}</td><td>{esc(e['kind'])}</td><td class='mono'>{esc(e['time'])}</td><td class='mono'>{esc(e['record_hash_short'])}…</td></tr>"
        for e in rep["evidence"]
    )
    rows_acc = "".join(
        f"<tr><td>{a['n']}</td><td class='mono'>{esc(a['time'])}</td><td>{esc(a['actor'])}</td><td>{esc(a['action'])}</td><td>{'yes' if a['allowed'] else '<b>no</b>'}</td></tr>"
        for a in rep["access_log"]
    )
    ok_txt = "Chain valid" if v["ok"] else "INTEGRITY PROBLEM DETECTED"
    ok_cls = "ok" if v["ok"] else "bad"
    proof_line = ""
    if rep.get("merkle_proof_example"):
        p = rep["merkle_proof_example"]
        proof_line = f"<li>Inclusion proof for record {p['seq']} verified against the Merkle root: <b>{'yes' if p.get('verified') else 'NO'}</b> ({len(p.get('path', []))} hashes)</li>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(rep['title'])}</title>
<style>
body{{font-family:'Segoe UI',system-ui,-apple-system,sans-serif;margin:0;background:#f4f6fb;color:#16233a;line-height:1.5}}
main{{max-width:960px;margin:0 auto;padding:28px 20px 60px}}
h1{{font-size:26px;margin:0 0 4px}} h2{{font-size:17px;margin:30px 0 10px;border-bottom:2px solid #e2e8f4;padding-bottom:6px}}
.meta{{color:#5a6b85;font-size:14px}} .pill{{display:inline-block;padding:3px 10px;border-radius:999px;font-size:13px;font-weight:600;background:#e8eefc;color:#1c3f94}}
.box{{background:#fff;border:1px solid #dfe6f2;border-radius:12px;padding:16px 18px;margin-top:14px}}
.note{{background:#fff8e6;border:1px solid #f0d58a;border-radius:12px;padding:12px 16px;font-size:14px;margin-top:14px}}
table{{width:100%;border-collapse:collapse;font-size:14px;background:#fff}}
th,td{{text-align:left;padding:7px 9px;border-bottom:1px solid #e8edf6;vertical-align:top}}
th{{background:#f0f4fb;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#51617b}}
.mono{{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12.5px}}
.ok{{color:#0b6b3a;font-weight:700}} .bad{{color:#a4161a;font-weight:700}}
ul{{margin:8px 0 0 18px;padding:0}} code{{font-size:12.5px;word-break:break-all}}
</style></head><body><main>
<h1>{esc(rep['title'])}</h1>
<div class="meta">Generated {esc(rep['generated_at_text'])} · <span class="pill">{esc(rep['status_label'])}</span></div>
<div class="note">{esc(rep['disclaimer'])}</div>
<div class="box">
<h2 style="margin-top:0">Incident</h2>
<table><tbody>
<tr><th>Reference</th><td>{esc(inc.get('ref',''))}</td><th>Opened</th><td>{esc(iso_local(inc.get('opened_at',0)))}</td></tr>
<tr><th>Activation</th><td>{esc(inc.get('method_label', inc.get('method','')))}</td><th>Grace window</th><td>{esc(str(inc.get('grace_s','')))} s</td></tr>
<tr><th>Contextual assessment</th><td colspan="3">{esc(json.dumps(inc.get('assessment')) if inc.get('assessment') else '—')}</td></tr>
</tbody></table>
</div>
<h2>Chronology</h2>
<table><thead><tr><th>#</th><th>Time</th><th>Event</th><th>Detail</th></tr></thead><tbody>{rows_chr}</tbody></table>
<h2>Sealed evidence records</h2>
<table><thead><tr><th>Seq</th><th>Kind</th><th>Time</th><th>Record hash</th></tr></thead><tbody>{rows_ev}</tbody></table>
<h2>Integrity verification</h2>
<div class="box"><div class="{ok_cls}">{ok_txt}</div>
<ul>
<li>{v['n_records']} records, {v['n_anchors']} signed checkpoints</li>
<li>Chain head: <code>{esc(v['head_hash'])}</code></li>
<li>Merkle root: <code>{esc(v['merkle_root'])}</code></li>
{proof_line}
</ul></div>
<h2>Access log (recent)</h2>
<table><thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Allowed</th></tr></thead><tbody>{rows_acc}</tbody></table>
</main></body></html>"""
