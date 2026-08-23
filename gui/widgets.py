import tkinter as tk
from gui.themes import PANEL_COLOR, BORDER_COLOR, TEXT_MUTED

def crear_tarjeta_stat(parent: tk.Frame, titulo: str, valor_inicial: str, color: str) -> tk.Label:
    """Crea una tarjeta de estadística para el dashboard."""
    frame = tk.Frame(parent, bg=PANEL_COLOR, highlightthickness=1, highlightbackground=BORDER_COLOR, padx=10, pady=15)
    frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=5)
    
    tk.Label(frame, text=titulo, bg=PANEL_COLOR, fg=TEXT_MUTED, font=("Arial", 8, "bold")).pack(anchor=tk.W)
    
    lbl_valor = tk.Label(frame, text=valor_inicial, bg=PANEL_COLOR, fg=color, font=("Consolas", 20, "bold"))
    lbl_valor.pack(anchor=tk.W, pady=(5,0))
    
    return lbl_valor