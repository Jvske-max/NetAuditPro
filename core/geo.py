import json
import urllib.request
import urllib.error
import ipaddress
from typing import Dict, Any

def obtener_geolocalizacion(objetivo: str) -> Dict[str, Any]:
    """
    Consulta la API gratuita de ip-api.com para obtener datos de geolocalización.
    """
    # Excluimos "localhost" o IPs locales obvias para ahorrar tiempo y peticiones
    if objetivo in ["127.0.0.1", "localhost", "0.0.0.0"]:
        return {"status": "local", "message": "Red de área local (Loopback)"}
        
    try:
        if ipaddress.ip_address(objetivo).is_private:
            return {"status": "local", "message": "Red privada (RFC 1918)"}
    except ValueError:
        pass

    # Endpoint de la API (Solo HTTP en el tier gratuito)
    # Pedimos campos específicos para optimizar la descarga de datos
    url = f"http://ip-api.com/json/{objetivo}?fields=status,message,country,city,isp,org,query"
    
    try:
        # Configuramos un User-Agent personalizado (buena práctica al consumir APIs)
        req = urllib.request.Request(
            url, 
            headers={'User-Agent': 'NetAuditPro-Academic/2.0'}
        )
        
        # Timeout estricto de 3 segundos. Si la API se cae, nuestro escáner no debe congelarse.
        with urllib.request.urlopen(req, timeout=3.0) as response:
            data = json.loads(response.read().decode('utf-8'))
            return data
            
    except urllib.error.URLError as e:
        return {"status": "error", "message": f"Error de red: {str(e)}"}
    except Exception as e:
        return {"status": "error", "message": "Error desconocido al procesar GeoIP"}