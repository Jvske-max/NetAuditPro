import socket
from typing import Optional, Dict, Any

from core.banner import obtener_banner
from core.vuln_db import analizar_vulnerabilidad, SERVICE_NAMES

def escanear_puerto(ip: str, puerto: int) -> Optional[Dict[str, Any]]:
    """
    Intenta conectar al puerto dado. Si está abierto, recicla la conexión
    para obtener el banner sin generar ruido de red innecesario.
    """
    conexion = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # Tiempo de conexión muy corto para barrer rápido
    conexion.settimeout(0.5) 
    
    try:
        # Hacemos el 3-way handshake de TCP una única vez
        if conexion.connect_ex((ip, puerto)) == 0:
            
            # ¡La puerta está abierta! Pasamos la conexión VIVA a banner.py
            banner = obtener_banner(conexion)
            
            # Analizamos y etiquetamos
            seguridad = analizar_vulnerabilidad(banner, puerto)
            servicio = SERVICE_NAMES.get(puerto, "Desconocido")
            
            return {
                "puerto": puerto,
                "servicio": servicio,
                "banner": banner,
                "seguridad": seguridad,
            }
        return None
    except Exception:
        return None
    finally:
        # Siempre cerramos la conexión al terminar para no agotar recursos
        conexion.close()
