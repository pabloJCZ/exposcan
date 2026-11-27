"""Generacion de informes en JSON, CSV y HTML."""
from __future__ import annotations

import csv
import html
import json
import os
from datetime import datetime
from typing import List

from ..core.enumerator import Finding
from ..core.headers import HeadersReport

SEV_ORDER = {"critica": 0, "alta": 1, "media": 2, "baja": 3, "info": 4}
SEV_COLOR = {"critica": "#b71c1c", "alta": "#e65100", "media": "#f9a825",
             "baja": "#558b2f", "info": "#546e7a"}


def _sorted(findings: List[Finding]) -> List[Finding]:
    return sorted(findings, key=lambda f: (SEV_ORDER.get(f.severity, 9),
                                           -f.confidence))


def write_json(path: str, data: dict) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


def write_csv(path: str, findings: List[Finding]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["severidad", "categoria", "ruta", "url", "http",
                    "confianza", "motivo", "notas_ia", "origen_ia"])
        for f in _sorted(findings):
            w.writerow([f.severity, f.category, f.path, f.url, f.status,
                        f.confidence, f.reason, f.ai_notes, f.ai_source])


def build_payload(target: str, findings: List[Finding],
                  headers: HeadersReport | None, git_result,
                  recommendations: str, meta: dict) -> dict:
    return {
        "objetivo": target,
        "fecha": datetime.now().isoformat(timespec="seconds"),
        "meta": meta,
        "resumen": {
            "total_hallazgos": len(findings),
            "por_severidad": _count_by_sev(findings),
        },
        "hallazgos": [f.to_dict() for f in _sorted(findings)],
        "cabeceras": headers.to_dict() if headers else None,
        "git": git_result.__dict__ if git_result else None,
        "recomendaciones": recommendations,
    }


def _count_by_sev(findings: List[Finding]) -> dict:
    c = {}
    for f in findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return c


def write_html(path: str, payload: dict) -> None:
    f = payload
    rows = ""
    for h in f["hallazgos"]:
        color = SEV_COLOR.get(h["severity"], "#546e7a")
        rows += f"""<tr>
<td><span class="sev" style="background:{color}">{html.escape(h['severity'])}</span></td>
<td>{html.escape(h['category'])}</td>
<td class="mono">{html.escape(h['path'])}</td>
<td>{h['status']}</td>
<td>{h['confidence']}</td>
<td>{html.escape(h['ai_notes'])}</td>
<td class="mono">{html.escape(h.get('ai_source', ''))}</td>
</tr>"""

    hdr_rows = ""
    if f.get("cabeceras"):
        for i in f["cabeceras"]["issues"]:
            badge = {"ok": "#2e7d32", "falta": "#c62828", "debil": "#e65100"}.get(i["status"], "#555")
            hdr_rows += (f"<tr><td class='mono'>{html.escape(i['check'])}</td>"
                         f"<td><span class='sev' style='background:{badge}'>{i['status']}</span></td>"
                         f"<td>{html.escape(i['severity'])}</td>"
                         f"<td>{html.escape(i['detail'])}</td></tr>")

    sev = f["resumen"]["por_severidad"]
    chips = " ".join(
        f"<span class='chip' style='background:{SEV_COLOR.get(k,'#555')}'>{k}: {v}</span>"
        for k, v in sorted(sev.items(), key=lambda kv: SEV_ORDER.get(kv[0], 9)))

    git_html = ""
    if f.get("git"):
        g = f["git"]
        git_html = (f"<h2>Repositorio .git</h2><p>Expuesto: <b>{g.get('exposed')}</b>. "
                    f"Objetos recuperados: {g.get('objects_recovered',0)}. "
                    f"Ficheros reconstruidos: {len(g.get('files_written') or [])}.</p>"
                    f"<p class='mono'>{html.escape(g.get('message',''))}</p>")

    recs = html.escape(f.get("recomendaciones", "")).replace("\n", "<br>")

    doc = f"""<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>Informe ExpoScan - {html.escape(f['objetivo'])}</title>
<style>
body{{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f8;color:#1f2933}}
header{{background:#14304a;color:#fff;padding:22px 28px}}
header h1{{margin:0;font-size:20px}} header .sub{{opacity:.8;font-size:13px;margin-top:4px}}
main{{max-width:980px;margin:20px auto;padding:0 20px}}
.card{{background:#fff;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,.08);padding:18px 20px;margin-bottom:18px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:7px 9px;border-bottom:1px solid #eceff1;vertical-align:top}}
th{{background:#f0f3f6;font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:#546e7a}}
.mono{{font-family:Consolas,monospace;font-size:12px}}
.sev,.chip{{color:#fff;padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}}
.chip{{margin-right:6px;display:inline-block}}
h2{{font-size:15px;color:#14304a;border-bottom:1px solid #e0e4e8;padding-bottom:5px}}
pre{{white-space:pre-wrap}}
</style></head><body>
<header><h1>Informe de exposicion web &mdash; ExpoScan</h1>
<div class="sub">Objetivo: {html.escape(f['objetivo'])} &middot; {f['fecha']} &middot; motor IA: {html.escape(str(f['meta'].get('ai_mode','')))}</div></header>
<main>
<div class="card"><h2>Resumen</h2><p>{f['resumen']['total_hallazgos']} hallazgo(s).</p><p>{chips or 'Sin hallazgos.'}</p></div>
<div class="card"><h2>Hallazgos</h2><table>
<tr><th>Severidad</th><th>Categoria</th><th>Ruta</th><th>HTTP</th><th>Confianza</th><th>Notas IA</th><th>Origen</th></tr>
{rows or '<tr><td colspan=7>Ninguno</td></tr>'}</table></div>
{f'<div class="card"><h2>Cabeceras y TLS</h2><table><tr><th>Check</th><th>Estado</th><th>Sev.</th><th>Detalle</th></tr>{hdr_rows}</table></div>' if hdr_rows else ''}
{f'<div class="card">{git_html}</div>' if git_html else ''}
<div class="card"><h2>Recomendaciones</h2><pre>{recs}</pre></div>
<div class="card" style="font-size:11px;color:#78909c">Generado por ExpoScan. Uso exclusivo en objetivos con autorizacion expresa.</div>
</main></body></html>"""
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(doc)


def write_all(out_dir: str, payload: dict, findings: List[Finding]) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    paths = {
        "json": os.path.join(out_dir, "informe.json"),
        "csv": os.path.join(out_dir, "informe.csv"),
        "html": os.path.join(out_dir, "informe.html"),
    }
    write_json(paths["json"], payload)
    write_csv(paths["csv"], findings)
    write_html(paths["html"], payload)
    return paths
