import sqlite3
import json
import os
from datetime import datetime
from typing import List, Dict, Any, Optional

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "netaudit_history.db")


def inicializar_bd() -> None:
    """Crea la base de datos y la tabla si no existen."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS escaneos (
                id               INTEGER PRIMARY KEY AUTOINCREMENT,
                objetivo         TEXT    NOT NULL,
                fecha            TEXT    NOT NULL,
                puertos_abiertos INTEGER DEFAULT 0,
                vulnerabilidades INTEGER DEFAULT 0,
                nivel_riesgo     TEXT    DEFAULT 'SEGURO',
                tiempo_total     REAL    DEFAULT 0.0,
                resultados_json  TEXT    DEFAULT '[]'
            )
        """)
        conn.commit()


def guardar_escaneo(
    objetivo: str,
    resultados: List[Dict[str, Any]],
    vulns: int,
    riesgo: str,
    tiempo: float,
) -> int:
    """Persiste un escaneo completo y devuelve su ID."""
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute(
            """
            INSERT INTO escaneos
                (objetivo, fecha, puertos_abiertos, vulnerabilidades, nivel_riesgo, tiempo_total, resultados_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                objetivo,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                len(resultados),
                vulns,
                riesgo,
                tiempo,
                json.dumps(resultados, ensure_ascii=False),
            ),
        )
        conn.commit()
        return cursor.lastrowid


def obtener_historial(limite: int = 100) -> List[Dict[str, Any]]:
    """Devuelve los últimos `limite` escaneos sin el JSON de resultados (para la tabla)."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT id, objetivo, fecha, puertos_abiertos, vulnerabilidades, nivel_riesgo, tiempo_total
            FROM escaneos
            ORDER BY fecha DESC
            LIMIT ?
            """,
            (limite,),
        ).fetchall()
    return [dict(r) for r in rows]


def obtener_detalle_escaneo(escaneo_id: int) -> Optional[Dict[str, Any]]:
    """Devuelve todos los datos de un escaneo, incluyendo sus resultados deserializados."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT * FROM escaneos WHERE id = ?", (escaneo_id,)
        ).fetchone()
    if not row:
        return None
    data = dict(row)
    data["resultados"] = json.loads(data.pop("resultados_json", "[]"))
    return data


def eliminar_escaneo(escaneo_id: int) -> None:
    """Elimina un escaneo por ID."""
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("DELETE FROM escaneos WHERE id = ?", (escaneo_id,))
        conn.commit()


def comparar_con_anterior(
    objetivo: str, resultados_actuales: List[Dict[str, Any]]
) -> Dict[str, Any]:
    """
    Compara el escaneo actual con el más reciente del mismo objetivo.
    Devuelve un dict con 'nuevo' (bool) y 'cambios' (list de dicts).
    """
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            """
            SELECT resultados_json FROM escaneos
            WHERE objetivo = ?
            ORDER BY fecha DESC
            LIMIT 1
            """,
            (objetivo,),
        ).fetchone()

    if not row:
        return {"nuevo": True, "cambios": []}

    anteriores: Dict[int, Dict] = {
        r["puerto"]: r for r in json.loads(row["resultados_json"])
    }
    actuales: Dict[int, Dict] = {r["puerto"]: r for r in resultados_actuales}

    cambios = []
    for puerto in sorted(set(actuales) - set(anteriores)):
        cambios.append({
            "tipo": "nuevo",
            "puerto": puerto,
            "banner": actuales[puerto]["banner"],
        })
    for puerto in sorted(set(anteriores) - set(actuales)):
        cambios.append({
            "tipo": "cerrado",
            "puerto": puerto,
            "banner": anteriores[puerto]["banner"],
        })

    return {"nuevo": False, "cambios": cambios}
