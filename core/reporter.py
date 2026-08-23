import json
import html  # NUEVO: Importación crucial para prevenir ataques XSS
from datetime import datetime
from typing import List, Dict, Any


def _nombre_archivo(formato: str) -> str:
    fecha = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return f"reporte_netaudit_{fecha}.{formato}"


# ---------------------------------------------------------------------------
# TXT
# ---------------------------------------------------------------------------
def generar_reporte_txt(
    resultados: List[Dict[str, Any]], objetivo: str, tiempo_total: float
) -> str:
    nombre = _nombre_archivo("txt")
    with open(nombre, "w", encoding="utf-8") as f:
        f.write("=" * 60 + "\n")
        f.write(" REPORTE TÉCNICO — NetAudit Pro\n")
        f.write("=" * 60 + "\n")
        f.write(f"Objetivo  : {objetivo}\n")
        f.write(f"Fecha     : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Duración  : {tiempo_total} segundos\n")
        f.write(f"Puertos   : {len(resultados)} abiertos\n")
        vulns = sum(1 for r in resultados if r["seguridad"]["peligro"])
        f.write(f"Vulns     : {vulns} detectadas\n")
        f.write("=" * 60 + "\n\n")

        if resultados:
            for res in sorted(resultados, key=lambda x: x["puerto"]):
                f.write(f"> PUERTO {res['puerto']} [ABIERTO]  —  {res.get('servicio', '?')}\n")
                f.write(f"  Banner : {res['banner']}\n")
                f.write(f"  Estado : {res['seguridad']['estado']}\n")
                f.write("-" * 40 + "\n")
        else:
            f.write("[!] No se detectaron puertos abiertos.\n")

        f.write(f"\nFin del reporte — NetAudit Pro\n")
    return nombre


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------
def generar_reporte_json(
    resultados: List[Dict[str, Any]], objetivo: str, tiempo_total: float
) -> str:
    nombre = _nombre_archivo("json")
    data = {
        "meta": {
            "objetivo": objetivo,
            "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tiempo_total_segundos": tiempo_total,
            "total_puertos_abiertos": len(resultados),
            "total_vulnerabilidades": sum(
                1 for r in resultados if r["seguridad"]["peligro"]
            ),
        },
        "resultados": sorted(resultados, key=lambda x: x["puerto"]),
    }
    with open(nombre, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    return nombre


# ---------------------------------------------------------------------------
# HTML
# ---------------------------------------------------------------------------
def generar_reporte_html(
    resultados: List[Dict[str, Any]], objetivo: str, tiempo_total: float
) -> str:
    nombre = _nombre_archivo("html")
    vulns = sum(1 for r in resultados if r["seguridad"]["peligro"])
    fecha = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Sanitizamos el objetivo (IP/Hostname) por precaución
    objetivo_seguro = html.escape(objetivo)

    filas = ""
    for res in sorted(resultados, key=lambda x: x["puerto"]):
        peligro = res["seguridad"]["peligro"]
        nivel = res["seguridad"].get("nivel", "info")
        
        if nivel == "critico":
            badge_color, badge_bg = "#ff6b6b", "rgba(255,107,107,0.12)"
        elif nivel == "medio":
            badge_color, badge_bg = "#ffc145", "rgba(255,193,69,0.12)"
        else:
            badge_color, badge_bg = "#00ff88", "rgba(0,255,136,0.08)"

        # --- PROTECCIÓN XSS APLICADA AQUÍ ---
        # Escapamos cualquier inyección HTML o JS proveniente del servidor remoto
        banner_seguro = html.escape(res.get('banner', ''))
        servicio_seguro = html.escape(res.get('servicio', '—'))

        estado_html = (
            f'<span style="color:{badge_color};background:{badge_bg};'
            f'padding:2px 8px;border-radius:4px;font-size:.82em">'
            f'{html.escape(res["seguridad"]["estado"])}</span>'
        )
        row_style = 'style="background:rgba(255,107,107,0.04)"' if peligro else ""
        
        # Inyectamos las variables _seguras_ en lugar de las crudas
        filas += f"""
        <tr {row_style}>
            <td style="font-weight:bold;color:#00b4d8">{res['puerto']}</td>
            <td>{servicio_seguro}</td>
            <td style="font-size:.83em;color:#9ca3af;max-width:340px;
                       overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
                title="{banner_seguro}">{banner_seguro[:80]}</td>
            <td>{estado_html}</td>
        </tr>"""

    html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>NetAudit Pro — Reporte {objetivo_seguro}</title>
<style>
  *{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:#060b16;color:#e2e8f0;font-family:Consolas,monospace;padding:30px 40px}}
  h1{{color:#00ff88;font-size:1.6em;margin-bottom:4px}}
  .meta{{color:#6b7280;font-size:.88em;margin-bottom:24px}}
  .stats{{display:flex;gap:12px;margin-bottom:28px;flex-wrap:wrap}}
  .stat{{background:#0d1525;border:1px solid #1a2235;border-radius:10px;
         padding:16px 24px;min-width:130px}}
  .stat .label{{font-size:.75em;color:#6b7280;text-transform:uppercase;
                letter-spacing:.06em;margin-bottom:6px}}
  .stat .val{{font-size:1.9em;font-weight:bold}}
  table{{width:100%;border-collapse:collapse;margin-top:8px}}
  thead th{{background:#0d1525;color:#6b7280;text-align:left;padding:10px 12px;
            font-size:.8em;text-transform:uppercase;letter-spacing:.05em;
            border-bottom:1px solid #1a2235}}
  tbody td{{padding:10px 12px;border-bottom:1px solid #1a2235;vertical-align:middle}}
  tbody tr:hover td{{background:#0d1525}}
  .footer{{color:#4b5563;margin-top:30px;font-size:.8em;border-top:1px solid #1a2235;
           padding-top:14px}}
  h2{{color:#00b4d8;font-size:1.05em;margin-bottom:12px;
      border-bottom:1px solid #1a2235;padding-bottom:8px}}
</style>
</head>
<body>
<h1>🛡️ NetAudit Pro — Reporte de Auditoría</h1>
<p class="meta">Objetivo: <strong style="color:#e2e8f0">{objetivo_seguro}</strong>
  &nbsp;|&nbsp; Fecha: {fecha}
  &nbsp;|&nbsp; Duración: {tiempo_total}s</p>

<div class="stats">
  <div class="stat">
    <div class="label">Puertos Abiertos</div>
    <div class="val" style="color:#00ff88">{len(resultados)}</div>
  </div>
  <div class="stat">
    <div class="label">Vulnerabilidades</div>
    <div class="val" style="color:#ff6b6b">{vulns}</div>
  </div>
  <div class="stat">
    <div class="label">Tiempo Total</div>
    <div class="val" style="color:#ffc145">{tiempo_total}s</div>
  </div>
  <div class="stat">
    <div class="label">Nivel de Riesgo</div>
    <div class="val" style="color:{'#ff6b6b' if vulns > 0 else '#00ff88'}">
      {'CRÍTICO' if vulns > 0 else 'BAJO' if resultados else 'SEGURO'}
    </div>
  </div>
</div>

<h2>Resultados Detallados</h2>
<table>
  <thead>
    <tr>
      <th style="width:80px">Puerto</th>
      <th style="width:120px">Servicio</th>
      <th>Banner / Versión</th>
      <th style="width:280px">Estado de Seguridad</th>
    </tr>
  </thead>
  <tbody>
    {filas if filas else
     '<tr><td colspan="4" style="color:#6b7280;text-align:center;padding:20px">'
     'No se detectaron puertos abiertos.</td></tr>'}
  </tbody>
</table>

<div class="footer">
  Generado automáticamente por <strong>NetAudit Pro</strong> · {fecha}
</div>
</body>
</html>"""

    with open(nombre, "w", encoding="utf-8") as f:
        f.write(html_content)
    return nombre