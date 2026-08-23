import tkinter as tk
from tkinter import scrolledtext, ttk, messagebox
import threading
import concurrent.futures
import time
from typing import Any, List, Dict, Optional

from gui.themes import *
from gui.widgets import crear_tarjeta_stat
from core.scanner import escanear_puerto
from core.reporter import generar_reporte_txt, generar_reporte_json, generar_reporte_html
from core.vuln_db import VULNERABILIDADES_CONOCIDAS
from core.geo import obtener_geolocalizacion
from db.history import (
    inicializar_bd,
    guardar_escaneo,
    obtener_historial,
    obtener_detalle_escaneo,
    eliminar_escaneo,
    comparar_con_anterior,
)


class NetAuditProGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("NetAudit Pro v2.0 - Auditoría de Red")
        self.root.geometry("980x720")
        self.root.configure(bg=BG_COLOR)

        self._detener_escaneo = threading.Event()
        inicializar_bd()
        self._configurar_estilos()
        self._construir_ui()

    # -----------------------------------------------------------------------
    # Estilos globales ttk
    # -----------------------------------------------------------------------
    def _configurar_estilos(self):
        style = ttk.Style()
        style.theme_use("default")

        # Notebook
        style.configure("TNotebook", background=BG_COLOR, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background=PANEL_COLOR,
            foreground=TEXT_MUTED,
            padding=[18, 7],
            font=("Arial", 10),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", BG_COLOR)],
            foreground=[("selected", ACCENT_GREEN)],
        )

        # Progress bar
        style.configure(
            "NetAudit.Horizontal.TProgressbar",
            troughcolor=PANEL_COLOR,
            background=ACCENT_GREEN,
            borderwidth=0,
            thickness=6,
        )

        # Treeview del historial
        style.configure(
            "History.Treeview",
            background=PANEL_COLOR,
            foreground=TEXT_MAIN,
            fieldbackground=PANEL_COLOR,
            font=("Consolas", 10),
            rowheight=30,
            borderwidth=0,
        )
        style.configure(
            "History.Treeview.Heading",
            background=TERM_BG,
            foreground=TEXT_MUTED,
            font=("Arial", 9, "bold"),
            relief=tk.FLAT,
        )
        style.map(
            "History.Treeview",
            background=[("selected", BORDER_COLOR)],
            foreground=[("selected", TEXT_MAIN)],
        )

    # -----------------------------------------------------------------------
    # Layout principal
    # -----------------------------------------------------------------------
    def _construir_ui(self):
        # Header
        header = tk.Frame(self.root, bg=BG_COLOR, pady=12, padx=20)
        header.pack(fill=tk.X)
        tk.Label(
            header, text="🛡️ NetAudit Pro",
            font=("Arial", 20, "bold"), bg=BG_COLOR, fg=TEXT_MAIN,
        ).pack(side=tk.LEFT)
        tk.Label(
            header,
            text=f"Firmas activas: {len(VULNERABILIDADES_CONOCIDAS)}",
            font=("Arial", 10), bg=BG_COLOR, fg=ACCENT_BLUE,
        ).pack(side=tk.RIGHT)

        # Notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        self.tab_scanner = tk.Frame(self.notebook, bg=BG_COLOR)
        self.tab_historial = tk.Frame(self.notebook, bg=BG_COLOR)
        self.notebook.add(self.tab_scanner, text="  🔍  Escáner  ")
        self.notebook.add(self.tab_historial, text="  📋  Historial  ")

        self._construir_tab_scanner()
        self._construir_tab_historial()
        self.notebook.bind("<<NotebookTabChanged>>", self._on_tab_changed)

    # -----------------------------------------------------------------------
    # Tab: Escáner
    # -----------------------------------------------------------------------
    def _construir_tab_scanner(self):
        # --- Controles de entrada ---
        ctrl = tk.Frame(self.tab_scanner, bg=BG_COLOR, padx=20, pady=10)
        ctrl.pack(fill=tk.X)

        def entry(parent, default, width=18):
            e = tk.Entry(
                parent, bg=PANEL_COLOR, fg=TEXT_MAIN, insertbackground=TEXT_MAIN,
                font=("Consolas", 11), highlightthickness=1,
                highlightbackground=BORDER_COLOR, relief=tk.FLAT, width=width,
            )
            e.insert(0, default)
            return e

        tk.Label(ctrl, text="IP Objetivo:", bg=BG_COLOR, fg=TEXT_MUTED, font=("Arial", 10)).grid(row=0, column=0, padx=5, sticky=tk.W)
        self.entry_ip = entry(ctrl, "127.0.0.1")
        self.entry_ip.grid(row=0, column=1, padx=5)

        tk.Label(ctrl, text="Puertos:", bg=BG_COLOR, fg=TEXT_MUTED, font=("Arial", 10)).grid(row=0, column=2, padx=(15, 5), sticky=tk.W)
        self.entry_inicio = entry(ctrl, "1", width=7)
        self.entry_inicio.grid(row=0, column=3)
        tk.Label(ctrl, text="—", bg=BG_COLOR, fg=TEXT_MUTED).grid(row=0, column=4, padx=2)
        self.entry_fin = entry(ctrl, "1024", width=7)
        self.entry_fin.grid(row=0, column=5)

        tk.Label(ctrl, text="Exportar:", bg=BG_COLOR, fg=TEXT_MUTED, font=("Arial", 10)).grid(row=0, column=6, padx=(20, 5), sticky=tk.W)
        self.var_formato = tk.StringVar(value="HTML")
        for i, fmt in enumerate(["TXT", "JSON", "HTML"]):
            tk.Radiobutton(
                ctrl, text=fmt, variable=self.var_formato, value=fmt,
                bg=BG_COLOR, fg=TEXT_MUTED, selectcolor=PANEL_COLOR,
                activebackground=BG_COLOR, font=("Arial", 9),
            ).grid(row=0, column=7 + i)

        # --- Botones ---
        btn_frame = tk.Frame(self.tab_scanner, bg=BG_COLOR, padx=20)
        btn_frame.pack(fill=tk.X)

        self.btn_escanear = tk.Button(
            btn_frame, text="▶  INICIAR ESCANEO",
            bg=ACCENT_GREEN, fg=BG_COLOR, font=("Arial", 10, "bold"),
            relief=tk.FLAT, command=self.iniciar_hilo_escaneo,
            cursor="hand2", padx=15, pady=6,
        )
        self.btn_escanear.pack(side=tk.LEFT, pady=5)

        self.btn_detener = tk.Button(
            btn_frame, text="⏹  DETENER",
            bg=ACCENT_RED, fg=TEXT_MAIN, font=("Arial", 10, "bold"),
            relief=tk.FLAT, command=self.detener_escaneo,
            cursor="hand2", padx=15, pady=6, state=tk.DISABLED,
        )
        self.btn_detener.pack(side=tk.LEFT, padx=10, pady=5)

        # --- Dashboard ---
        stats = tk.Frame(self.tab_scanner, bg=BG_COLOR, padx=20, pady=5)
        stats.pack(fill=tk.X)
        self.lbl_puertos = crear_tarjeta_stat(stats, "PUERTOS ABIERTOS", "—", ACCENT_GREEN)
        self.lbl_servicios = crear_tarjeta_stat(stats, "SERVICIOS", "—", ACCENT_BLUE)
        self.lbl_vulns = crear_tarjeta_stat(stats, "VULNERABILIDADES", "—", ACCENT_RED)
        self.lbl_riesgo = crear_tarjeta_stat(stats, "RIESGO", "—", ACCENT_YELLOW)

        # --- Barra de progreso ---
        prog_frame = tk.Frame(self.tab_scanner, bg=BG_COLOR, padx=20)
        prog_frame.pack(fill=tk.X, pady=(4, 0))
        self.progress = ttk.Progressbar(
            prog_frame, style="NetAudit.Horizontal.TProgressbar",
            mode="determinate",
        )
        self.progress.pack(fill=tk.X)
        self.lbl_progreso = tk.Label(
            prog_frame, text="", bg=BG_COLOR, fg=TEXT_MUTED, font=("Consolas", 9),
        )
        self.lbl_progreso.pack(anchor=tk.W)

        # --- Terminal ---
        term_container = tk.Frame(
            self.tab_scanner, bg=PANEL_COLOR, padx=2, pady=2,
            highlightthickness=1, highlightbackground=BORDER_COLOR,
        )
        term_container.pack(fill=tk.BOTH, expand=True, padx=20, pady=8)

        term_header = tk.Frame(term_container, bg=TERM_BG, pady=5, padx=10)
        term_header.pack(fill=tk.X)
        tk.Label(
            term_header, text="🔴 🟡 🟢  audit-terminal",
            bg=TERM_BG, fg=TEXT_MUTED, font=("Consolas", 10),
        ).pack(side=tk.LEFT)

        self.txt_consola = scrolledtext.ScrolledText(
            term_container, bg=TERM_BG, fg=ACCENT_GREEN,
            font=("Consolas", 11), relief=tk.FLAT, insertbackground=ACCENT_GREEN,
        )
        self.txt_consola.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        for tag, fg in [
            ("info", TEXT_MAIN),
            ("alerta", ACCENT_RED),
            ("mutado", TEXT_MUTED),
            ("exito", ACCENT_GREEN),
            ("cambio", ACCENT_YELLOW),
        ]:
            self.txt_consola.tag_config(tag, foreground=fg)

        self.log("$ NetAudit Pro v2.0 — Sistema listo para auditar.", "mutado")

    # -----------------------------------------------------------------------
    # Tab: Historial
    # -----------------------------------------------------------------------
    def _construir_tab_historial(self):
        # Toolbar
        toolbar = tk.Frame(self.tab_historial, bg=BG_COLOR, padx=20, pady=10)
        toolbar.pack(fill=tk.X)
        tk.Label(
            toolbar, text="Historial de Escaneos",
            bg=BG_COLOR, fg=TEXT_MAIN, font=("Arial", 13, "bold"),
        ).pack(side=tk.LEFT)
        tk.Button(
            toolbar, text="🗑  Eliminar seleccionado",
            bg=ACCENT_RED, fg=TEXT_MAIN, font=("Arial", 9, "bold"),
            relief=tk.FLAT, command=self._eliminar_seleccionado,
            cursor="hand2", padx=10, pady=4,
        ).pack(side=tk.RIGHT)
        tk.Button(
            toolbar, text="↻  Actualizar",
            bg=PANEL_COLOR, fg=TEXT_MAIN, font=("Arial", 9),
            relief=tk.FLAT, command=self._cargar_historial,
            cursor="hand2", padx=10, pady=4,
        ).pack(side=tk.RIGHT, padx=8)

        # Treeview
        tree_wrap = tk.Frame(
            self.tab_historial, bg=PANEL_COLOR,
            highlightthickness=1, highlightbackground=BORDER_COLOR,
        )
        tree_wrap.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 6))

        cols = ("id", "objetivo", "fecha", "puertos", "vulns", "riesgo", "tiempo")
        self.tree_hist = ttk.Treeview(
            tree_wrap, columns=cols, show="headings",
            style="History.Treeview",
        )

        col_cfg = {
            "id":       ("#",          45,  "center"),
            "objetivo": ("Objetivo",  140,  "w"),
            "fecha":    ("Fecha",     155,  "w"),
            "puertos":  ("Puertos",    75,  "center"),
            "vulns":    ("Vulns",      65,  "center"),
            "riesgo":   ("Riesgo",     85,  "center"),
            "tiempo":   ("Tiempo (s)", 85,  "center"),
        }
        for col, (label, width, anchor) in col_cfg.items():
            self.tree_hist.heading(col, text=label)
            self.tree_hist.column(col, width=width, anchor=anchor)  # type: ignore

        sb = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=self.tree_hist.yview)
        self.tree_hist.configure(yscrollcommand=sb.set)
        self.tree_hist.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb.pack(side=tk.RIGHT, fill=tk.Y)

        # Tags de color por nivel de riesgo
        self.tree_hist.tag_configure("critico", foreground=ACCENT_RED)
        self.tree_hist.tag_configure("medio", foreground=ACCENT_YELLOW)

        # Panel de detalle
        detail_frame = tk.Frame(
            self.tab_historial, bg=PANEL_COLOR,
            highlightthickness=1, highlightbackground=BORDER_COLOR,
        )
        detail_frame.pack(fill=tk.X, padx=20, pady=(0, 12))
        tk.Label(
            detail_frame, text="Detalle del escaneo seleccionado",
            bg=PANEL_COLOR, fg=TEXT_MUTED, font=("Arial", 9),
        ).pack(anchor=tk.W, padx=10, pady=(6, 2))
        self.txt_detalle = scrolledtext.ScrolledText(
            detail_frame, bg=TERM_BG, fg=TEXT_MAIN,
            font=("Consolas", 9), height=8, relief=tk.FLAT,
        )
        self.txt_detalle.pack(fill=tk.X, padx=5, pady=(0, 5))
        self.txt_detalle.tag_config("vuln", foreground=ACCENT_RED)
        self.txt_detalle.tag_config("ok",   foreground=ACCENT_GREEN)
        self.txt_detalle.tag_config("hdr",  foreground=ACCENT_BLUE)

        self.tree_hist.bind("<<TreeviewSelect>>", self._mostrar_detalle)

    # -----------------------------------------------------------------------
    # Historial — lógica
    # -----------------------------------------------------------------------
    def _on_tab_changed(self, _event):
        if self.notebook.index("current") == 1:
            self._cargar_historial()

    def _cargar_historial(self):
        for item in self.tree_hist.get_children():
            self.tree_hist.delete(item)
        for scan in obtener_historial():
            riesgo = scan["nivel_riesgo"]
            tag = "critico" if riesgo == "CRÍTICO" else "medio" if riesgo == "MEDIO" else ""
            self.tree_hist.insert(
                "", tk.END,
                values=(
                    scan["id"], scan["objetivo"], scan["fecha"],
                    scan["puertos_abiertos"], scan["vulnerabilidades"],
                    riesgo, scan["tiempo_total"],
                ),
                tags=(tag,),
            )

    def _mostrar_detalle(self, _event):
        sel = self.tree_hist.selection()
        if not sel:
            return
        escaneo_id = self.tree_hist.item(sel[0])["values"][0]
        detalle = obtener_detalle_escaneo(int(escaneo_id))
        if not detalle:
            return

        self.txt_detalle.delete(1.0, tk.END)
        self.txt_detalle.insert(
            tk.END,
            f"Objetivo: {detalle['objetivo']}  |  Fecha: {detalle['fecha']}"
            f"  |  Riesgo: {detalle['nivel_riesgo']}  |  "
            f"Duración: {detalle['tiempo_total']}s\n",
            "hdr",
        )
        self.txt_detalle.insert(tk.END, "─" * 72 + "\n", "hdr")

        for res in sorted(detalle.get("resultados", []), key=lambda x: x["puerto"]):
            peligro = res["seguridad"]["peligro"]
            prefix = "⚠ " if peligro else "✓ "
            tag = "vuln" if peligro else "ok"
            linea = (
                f"{prefix}Puerto {res['puerto']:5}  "
                f"{res.get('servicio','?'):14}  "
                f"{res['seguridad']['estado'][:55]}\n"
            )
            self.txt_detalle.insert(tk.END, linea, tag)

    def _eliminar_seleccionado(self):
        sel = self.tree_hist.selection()
        if not sel:
            return
        escaneo_id = self.tree_hist.item(sel[0])["values"][0]
        if messagebox.askyesno("Confirmar", f"¿Eliminar el escaneo #{escaneo_id}?"):
            eliminar_escaneo(int(escaneo_id))
            self._cargar_historial()
            self.txt_detalle.delete(1.0, tk.END)

    # -----------------------------------------------------------------------
    # Helpers UI thread-safe
    # -----------------------------------------------------------------------
    def log(self, mensaje: str, tag: Optional[str] = None):
        self.root.after(0, self._log_ui, mensaje, tag)

    def _log_ui(self, mensaje: str, tag: Optional[str]):
        self.txt_consola.insert(tk.END, mensaje + "\n", tag if tag else "")
        self.txt_consola.see(tk.END)

    def actualizar_stats(self, puertos, servicios, vulns, riesgo, color):
        self.root.after(0, lambda: self.lbl_puertos.config(text=str(puertos)))
        self.root.after(0, lambda: self.lbl_servicios.config(text=str(servicios)))
        self.root.after(0, lambda: self.lbl_vulns.config(text=str(vulns)))
        self.root.after(0, lambda: self.lbl_riesgo.config(text=riesgo, fg=color))

    def _set_progreso(self, completados, total):
        pct = int((completados / total) * 100)
        self.progress.config(value=pct)
        self.lbl_progreso.config(
            text=f"Escaneando... {completados}/{total} puertos ({pct}%)"
        )

    def actualizar_progreso(self, completados: int, total: int):
        self.root.after(0, self._set_progreso, completados, total)

    def restaurar_boton(self):
        self.root.after(0, lambda: self.btn_escanear.config(
            state=tk.NORMAL, text="▶  INICIAR ESCANEO", bg=ACCENT_GREEN
        ))
        self.root.after(0, lambda: self.btn_detener.config(state=tk.DISABLED))
        self.root.after(0, lambda: self.progress.config(value=100))
        self.root.after(0, lambda: self.lbl_progreso.config(text="Completado."))

    def detener_escaneo(self):
        self._detener_escaneo.set()
        self.log("[!] Señal de parada enviada — finalizando hilos activos...", "alerta")

    # -----------------------------------------------------------------------
    # Motor de escaneo
    # -----------------------------------------------------------------------
    def iniciar_hilo_escaneo(self):
        self._detener_escaneo.clear()
        self.btn_escanear.config(state=tk.DISABLED, text="ESCANEANDO...", bg=TEXT_MUTED)
        self.btn_detener.config(state=tk.NORMAL)
        self.txt_consola.delete(1.0, tk.END)
        self.progress.config(value=0)
        self.lbl_progreso.config(text="")
        self.actualizar_stats("...", "...", "...", "...", TEXT_MUTED)
        threading.Thread(target=self._ejecutar_escaneo, daemon=True).start()

    def _ejecutar_escaneo(self):
        objetivo = self.entry_ip.get().strip()
        try:
            p_inicio = int(self.entry_inicio.get())
            p_fin = int(self.entry_fin.get())
        except ValueError:
            self.log("[!] ERROR: Rango de puertos inválido.", "alerta")
            self.restaurar_boton()
            return

        total = p_fin - p_inicio + 1
        self.log(
            f"$ Escaneando {objetivo} | Puertos {p_inicio}–{p_fin} ({total} en total)",
            "mutado",
        )

        self.log("[*] Obteniendo inteligencia de red (GeoIP)...", "mutado")
        geo_data = obtener_geolocalizacion(objetivo)
        
        if geo_data.get("status") == "success":
            self.log(f"    [Geo] IP Pública : {geo_data.get('query')}", "info")
            self.log(f"    [Geo] Ubicación  : {geo_data.get('city')}, {geo_data.get('country')}", "info")
            self.log(f"    [Geo] ISP / Org  : {geo_data.get('isp')} / {geo_data.get('org')}", "info")
        elif geo_data.get("status") == "local":
            self.log(f"    [Geo] Objetivo detectado como red local aislada.", "mutado")
        else:
            msg = geo_data.get("message", "Desconocido")
            self.log(f"    [Geo] No disponible (Razón: {msg})", "mutado")
        self.log("-" * 50, "mutado")

        resultados: List[Dict[str, Any]] = []
        vulns = 0
        completados = 0
        tiempo_inicio = time.time()

        with concurrent.futures.ThreadPoolExecutor(max_workers=150) as executor:
            futuros = {
                executor.submit(escanear_puerto, objetivo, p): p
                for p in range(p_inicio, p_fin + 1)
            }
            for futuro in concurrent.futures.as_completed(futuros):
                if self._detener_escaneo.is_set():
                    executor.shutdown(wait=False, cancel_futures=True)
                    break

                completados += 1
                if completados % 25 == 0 or completados == total:
                    self.actualizar_progreso(completados, total)

                res = futuro.result()
                if res:
                    resultados.append(res)
                    servicio = res.get("servicio", "Desconocido")
                    linea = (
                        f"[+] Puerto {res['puerto']:5}  "
                        f"{servicio:13}  "
                        f"{res['banner'][:35]}"
                    )
                    if res["seguridad"]["peligro"]:
                        vulns += 1
                        self.log(linea + "  ⚠ [VULNERABLE]", "alerta")
                    else:
                        self.log(linea, "info")

        tiempo_total = round(time.time() - tiempo_inicio, 2)
        detenido = self._detener_escaneo.is_set()

        # --- Comparar con escaneo anterior ---
        comparacion = comparar_con_anterior(objetivo, resultados)
        if not comparacion["nuevo"] and comparacion["cambios"]:
            self.log("\n[~] Cambios respecto al escaneo anterior:", "cambio")
            for c in comparacion["cambios"]:
                tipo = "NUEVO  ↑" if c["tipo"] == "nuevo" else "CERRADO ↓"
                self.log(f"    [{tipo}] Puerto {c['puerto']} — {c['banner'][:40]}", "cambio")

        # --- Nivel de riesgo ---
        if vulns > 0:
            riesgo, color = "CRÍTICO", ACCENT_RED
        elif len(resultados) > 5:
            riesgo, color = "MEDIO", ACCENT_YELLOW
        elif resultados:
            riesgo, color = "BAJO", ACCENT_GREEN
        else:
            riesgo, color = "SEGURO", ACCENT_BLUE

        self.actualizar_stats(len(resultados), len(resultados), vulns, riesgo, color)

        # --- Guardar en historial (solo si hay resultados) ---
        if resultados:
            guardar_escaneo(objetivo, resultados, vulns, riesgo, tiempo_total)

        # --- Exportar reporte ---
        fmt = self.var_formato.get()
        exportadores = {
            "TXT":  generar_reporte_txt,
            "JSON": generar_reporte_json,
            "HTML": generar_reporte_html,
        }
        archivo = exportadores.get(fmt, generar_reporte_txt)(resultados, objetivo, tiempo_total)

        sufijo = " (escaneo interrumpido)" if detenido else ""
        self.log(
            f"\n[*] Completado en {tiempo_total}s | "
            f"{len(resultados)} puertos abiertos | {vulns} vulnerabilidades{sufijo}",
            "mutado",
        )
        self.log(f"[$] Reporte {fmt} exportado: {archivo}", "exito")
        self.restaurar_boton()
