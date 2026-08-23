import socket

def obtener_banner(conexion: socket.socket) -> str:
    """
    Lee el banner de una conexión ya establecida.
    Implementa un 'Fallback' inteligente para servicios HTTP en puertos desconocidos.
    """
    try:
        # Aumentamos el timeout solo para la escucha, no para la conexión
        conexion.settimeout(1.5)
        
        # Intento 1: Escuchar (Ideal para FTP, SSH, SMTP que hablan primero)
        banner = conexion.recv(1024).decode('utf-8', errors='ignore').strip()
        
        if banner:
            return banner
            
        # Intento 2: Si el servicio no dijo nada (está esperando que hablemos)
        # Enviamos un saludo genérico HTTP, que obliga a responder a servidores web y APIs
        conexion.send(b"HEAD / HTTP/1.1\r\n\r\n")
        banner_http = conexion.recv(1024).decode('utf-8', errors='ignore').strip()
        
        if banner_http:
            return banner_http
            
        return "Servicio silencioso (No devolvió banner)"
        
    except socket.timeout:
        # Intento 3 (Fallback): Si falló por tiempo de espera en el Intento 1, 
        # asumimos que es un servidor web esperando petición y probamos el Plan B.
        try:
            conexion.send(b"HEAD / HTTP/1.1\r\n\r\n")
            banner_http = conexion.recv(1024).decode('utf-8', errors='ignore').strip()
            if banner_http:
                return banner_http
            return "Servicio silencioso (Timeout de lectura)"
        except Exception:
            return "Servicio silencioso (No devolvió banner)"
            
    except Exception:
        return "No se pudo obtener banner"