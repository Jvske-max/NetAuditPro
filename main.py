import tkinter as tk
from gui.main_window import NetAuditProGUI

def main():
    """Punto de entrada principal para NetAudit Pro."""
    root = tk.Tk()
    app = NetAuditProGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()