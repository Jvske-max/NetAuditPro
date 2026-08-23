from typing import Dict, Any, Optional

# ---------------------------------------------------------------------------
# Mapa de nombres de servicio por puerto conocido
# ---------------------------------------------------------------------------
SERVICE_NAMES: Dict[int, str] = {
    21: "FTP",        22: "SSH",          23: "Telnet",
    25: "SMTP",       53: "DNS",          67: "DHCP",
    69: "TFTP",       80: "HTTP",         88: "Kerberos",
    110: "POP3",      111: "RPC",         119: "NNTP",
    123: "NTP",       135: "MSRPC",       139: "NetBIOS",
    143: "IMAP",      161: "SNMP",        179: "BGP",
    389: "LDAP",      443: "HTTPS",       445: "SMB",
    465: "SMTPS",     500: "IKE/VPN",     512: "rexec",
    513: "rlogin",    514: "Syslog",      587: "SMTP-Sub",
    631: "IPP",       636: "LDAPS",       873: "rsync",
    993: "IMAPS",     995: "POP3S",      1080: "SOCKS",
    1194: "OpenVPN", 1433: "MSSQL",      1521: "OracleDB",
    1723: "PPTP",    2049: "NFS",        2375: "Docker",
    2376: "Docker-TLS", 3000: "Dev-HTTP", 3306: "MySQL",
    3389: "RDP",     4369: "RabbitMQ",   5000: "Flask?",
    5432: "PostgreSQL", 5900: "VNC",     5984: "CouchDB",
    6379: "Redis",   6443: "K8s-API",    8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 8888: "Jupyter",  9000: "PHP-FPM",
    9090: "Prometheus", 9200: "Elasticsearch", 9300: "ES-Cluster",
    11211: "Memcached", 27017: "MongoDB", 27018: "MongoDB-S",
    50000: "SAP",    50070: "Hadoop",
}

# ---------------------------------------------------------------------------
# Puertos intrínsecamente peligrosos (independientemente del banner)
# ---------------------------------------------------------------------------
HIGH_RISK_PORTS: Dict[int, str] = {
    23:    "Telnet activo — protocolo sin cifrado, credenciales expuestas en texto plano.",
    69:    "TFTP activo — transferencia sin autenticación, frecuente en pivoting.",
    512:   "rexec activo — ejecución remota sin cifrado (protocolo obsoleto).",
    513:   "rlogin activo — login remoto sin cifrado (protocolo obsoleto).",
    2375:  "Docker API sin TLS — acceso completo al daemon de Docker.",
    4444:  "Puerto típico de shells de Metasploit/backdoors.",
    1234:  "Puerto de backdoor común en pruebas de penetración.",
    31337: "Puerto 'élite' — posible backdoor o herramienta de hacking.",
    6667:  "IRC — frecuentemente explotado por botnets y C2.",
    11211: "Memcached expuesto — puede usarse para amplificación DDoS.",
}

# ---------------------------------------------------------------------------
# Base de firmas de vulnerabilidades (banner → descripción + CVE)
# ---------------------------------------------------------------------------
VULNERABILIDADES_CONOCIDAS: Dict[str, str] = {

    # --- FTP ---
    "vsftpd 2.3.4":   "¡CRÍTICO! Backdoor malicioso en el binario oficial (CVE-2011-2523).",
    "ProFTPD 1.3.5":  "RCE sin auth vía módulo mod_copy (CVE-2015-3306).",
    "ProFTPD 1.3.3":  "RCE sin autenticación (CVE-2010-4221).",
    "wu-ftp":         "Buffer overflow clásico, acceso root posible (CVE-2000-0573).",
    "FileZilla Server 0": "Versión antigua con múltiples CVEs activos.",

    # --- SSH ---
    "OpenSSH_7.2p2":  "Enumeración de usuarios por canal de auth (CVE-2018-15473).",
    "OpenSSH_6.6":    "Sin soporte activo, múltiples CVEs sin parchear.",
    "OpenSSH_5":      "Versión EOL — múltiples vulnerabilidades críticas conocidas.",
    "FreeSSHd 1.0":   "Bypass de autenticación completo (CVE-2012-6066).",
    "Dropbear SSH":   "Múltiples vulnerabilidades históricas en versiones < 2016.74.",
    "libssh 0.6":     "Bypass de autenticación por bug en máquina de estados (CVE-2018-10933).",

    # --- HTTP / Web Servers ---
    "Apache/2.4.49":  "Path Traversal y RCE crítico (CVE-2021-41773).",
    "Apache/2.4.50":  "Variante del Path Traversal anterior (CVE-2021-42013).",
    "Apache/2.2":     "EOL — múltiples CVEs activos sin parchear.",
    "Apache/1.":      "EOL — sin soporte de seguridad.",
    "Microsoft-IIS/6.0": "Buffer overflow en WebDAV — RCE sin auth (CVE-2017-7269).",
    "Microsoft-IIS/5.0": "Múltiples RCE críticos conocidos.",
    "nginx/1.0":      "Versión obsoleta con múltiples CVEs de denegación de servicio.",
    "nginx/1.1":      "EOL — revisar actualización urgente.",
    "lighttpd/1.4.3": "Múltiples vulnerabilidades sin parche en versión 1.4.3x.",

    # --- SMB / Windows ---
    "Samba 4.7.1":    "SambaCry — RCE sin autenticación (CVE-2017-7494).",
    "Samba 3.":       "Múltiples RCE incluyendo EternalBlue-equivalente.",
    "Windows 5.0":    "MS17-010 EternalBlue muy probable — RCE sin auth.",
    "Windows 5.1":    "MS17-010 EternalBlue muy probable — RCE sin auth.",
    "Windows 5.2":    "MS17-010 EternalBlue — RCE (CVE-2017-0144).",

    # --- Bases de datos ---
    "MySQL 5.0":      "EOL — múltiples CVEs críticos activos.",
    "MySQL 5.1":      "Bypass de auth por error de comparación (CVE-2012-2122).",
    "MySQL 5.5":      "EOL — revisar parches de seguridad.",
    "PostgreSQL 9.0": "EOL — sin soporte de seguridad activo.",
    "PostgreSQL 9.1": "EOL — sin soporte de seguridad activo.",
    "MongoDB":        "Sin autenticación por defecto en versiones < 3.0, exposición total.",
    "Redis":          "Sin autenticación — acceso y escritura total a la BD en memoria.",
    "CouchDB":        "RCE vía API sin autenticación en versiones antiguas (CVE-2017-12635).",
    "Elasticsearch":  "Sin autenticación en versiones < 5.0 — datos completamente expuestos.",
    "Memcached":      "Sin autenticación — amplificación DDoS (CVE-2018-1000115).",

    # --- RDP ---
    "Microsoft Terminal Services": "BlueKeep — RCE sin auth posible (CVE-2019-0708).",
    "Microsoft Terminal Server":   "BlueKeep — RCE sin auth posible (CVE-2019-0708).",

    # --- VNC ---
    "RFB 003.003":    "VNC 3.3 — autenticación débil fácilmente bruteforceable.",
    "RFB 003.007":    "VNC sin autenticación o con contraseña débil — verificar.",
    "VNC":            "Revisar autenticación — frecuentemente expuesto sin contraseña.",

    # --- Aplicaciones Web / CMS ---
    "Drupal 7":       "Drupalgeddon2 — RCE crítico (CVE-2018-7600).",
    "Drupal 6":       "EOL — múltiples CVEs activos sin parche.",
    "WordPress/4.":   "Múltiples CVEs activos en versión 4.x.",
    "WordPress/3.":   "EOL — múltiples vulnerabilidades críticas.",
    "Joomla 3.4":     "RCE vía deserialización (CVE-2015-8562).",
    "phpMyAdmin":     "Múltiples CVEs históricos — verificar versión.",
    "Jenkins":        "RCE sin auth en versiones antiguas (CVE-2016-9299).",

    # --- Java / App Servers ---
    "Apache Tomcat/4": "EOL — múltiples RCE conocidos.",
    "Apache Tomcat/5": "EOL — múltiples vulnerabilidades críticas.",
    "Apache Tomcat/6": "EOL — varios CVEs de ejecución remota.",
    "Apache Tomcat/7.0.0": "Vulnerabilidad de ghostcat (CVE-2020-1938).",
    "JBoss":           "Deserialización Java — RCE (CVE-2017-12149).",
    "WebLogic":        "Múltiples RCE críticos por deserialización.",

    # --- Infraestructura / DevOps ---
    "Docker":         "Docker API expuesta — acceso total al host si sin TLS.",
    "Hadoop":         "HDFS NameNode sin auth — acceso total a datos.",

    # --- Protocolos inseguros ---
    "Telnet":         "¡CRÍTICO! Protocolo sin cifrado — credenciales en texto plano.",
    "FTP":            "Protocolo sin cifrado — credenciales expuestas. Usar SFTP/FTPS.",
    "rlogin":         "Protocolo obsoleto sin cifrado — reemplazar por SSH.",
    "rexec":          "Protocolo obsoleto sin cifrado — reemplazar por SSH.",

    # --- SSL/TLS obsoleto ---
    "SSLv2":          "SSL 2.0 — protocolo roto, múltiples ataques conocidos (DROWN).",
    "SSLv3":          "SSL 3.0 — POODLE attack (CVE-2014-3566).",
    "TLSv1.0":        "TLS 1.0 — BEAST attack y otras vulnerabilidades.",
}


def analizar_vulnerabilidad(
    banner: Optional[str], puerto: int = 0
) -> Dict[str, Any]:
    """
    Analiza un banner y/o número de puerto contra la BD de firmas.
    Devuelve un dict con 'estado', 'peligro' (bool) y 'nivel' (info/medio/critico).
    """
    # Puerto intrínsecamente peligroso sin banner
    if not banner or "No se pudo obtener banner" in banner or "silencioso" in banner:
        if puerto in HIGH_RISK_PORTS:
            return {
                "estado": f"ADVERTENCIA: {HIGH_RISK_PORTS[puerto]}",
                "peligro": True,
                "nivel": "medio",
            }
        return {"estado": "No evaluado", "peligro": False, "nivel": "info"}

    # Buscar firma en el banner
    banner_lower = banner.lower()
    for firma, descripcion in VULNERABILIDADES_CONOCIDAS.items():
        if firma.lower() in banner_lower:
            return {
                "estado": f"VULNERABLE: {descripcion}",
                "peligro": True,
                "nivel": "critico",
            }

    # Puerto peligroso aunque el banner no coincida con ninguna firma
    if puerto in HIGH_RISK_PORTS:
        return {
            "estado": f"ADVERTENCIA: {HIGH_RISK_PORTS[puerto]}",
            "peligro": True,
            "nivel": "medio",
        }

    return {
        "estado": "Sin firmas conocidas coincidentes",
        "peligro": False,
        "nivel": "info",
    }
