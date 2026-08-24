# 🛡️ NetAudit Pro

[![Python](https://img.shields.io/badge/Python-3.8%2B%20%7C%203.13-3776AB?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![Zero-Dependencies](https://img.shields.io/badge/Dependencias-Zero%20(Pure%20StdLib)-brightgreen?style=flat)](https://docs.python.org/3/library/)
[![Testing](https://img.shields.io/badge/Tests-TDD%20%2F%20Unittest-blue?style=flat&logo=pytest&logoColor=white)](tests/)
[![Seguridad](https://img.shields.io/badge/Seguridad-Anti--XSS%20%26%20Defensiva-red?style=flat)](#-seguridad-y-diseño-defensivo)
[![Plataforma](https://img.shields.io/badge/Plataforma-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey?style=flat)](#-inicio-rápido)

> **Herramienta de auditoría de seguridad de red, escaneo concurrente de puertos, banner grabbing inteligente y detección de vulnerabilidades, construida estrictamente sobre la biblioteca estándar de Python (Zero-Dependencies).**

---

## 📌 Resumen Ejecutivo

**NetAudit Pro** es una solución de auditoría y análisis de superficie de ataque diseñada para ingenieros de infraestructura, analistas de ciberseguridad y administradores de sistemas. Siguiendo una estricta filosofía **Zero-Dependencies**, opera sin librerías de terceros (no requiere `pip install`) aprovechando las capacidades nativas del lenguaje para la gestión de sockets TCP a bajo nivel, procesamiento concurrente mediante pools de hilos, persistencia relacional con SQLite y generación de reportes sanitizados contra ataques de inyección.

---

## 🚀 Aspectos Técnicos Destacados

* **Escaneo TCP de 3 Vías (`core/scanner.py`):** Realiza comprobaciones directas mediante sockets TCP (`connect_ex`) con timeouts de submilisegundos y reutilización de conexiones activas.
* **Reciclaje de Sockets y Banner Grabbing (`core/banner.py`):** Reutiliza la conexión del handshake TCP ya establecida para extraer el banner del servicio al instante, evitando reconexiones innecesarias y reduciendo la huella de tráfico en sistemas IDS/IPS.
* **Sondeo Inteligente de Protocolos:** Escucha pasivamente banners de bienvenida (FTP, SSH, SMTP) y ejecuta un fallback activo con peticiones `HEAD / HTTP/1.1\r\n\r\n` para forzar la respuesta de servidores web silenciosos.
* **Motor de Firmas y Evaluación de Riesgos CVE (`core/vuln_db.py`):** Cruza los banners obtenidos con una base de conocimiento curada para detectar servicios obsoletos, puertas traseras y configuraciones vulnerables conocidas.
* **Geolocalización OSINT con Filtrado RFC 1918 (`core/geo.py`):** Enriquece objetivos públicos mediante la API de `ip-api.com` e implementa detección previa de subredes privadas y loopback (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.1`) con `ipaddress` para evitar consultas externas innecesarias.
* **Detección de Deriva en Auditorías (*Stateful Diff*) (`db/history.py`):** Motor de base de datos relacional (SQLite) que calcula diferencias de conjuntos entre escaneos sucesivos para identificar puertos recién abiertos (`↑`) o cerrados (`↓`).
* **Generación Segura de Reportes (`core/reporter.py`):** Exporta evidencias en HTML con temática cyber, JSON estructurado y TXT plano, aplicando sanitización estricta (`html.escape`) para mitigar vulnerabilidades de *Stored XSS* provenientes de banners maliciosos.
* **Interfaz Gráfica Concurrente y Segura (`gui/`):** GUI moderna desarrollada con `Tkinter` puro que delega el escaneo a un `ThreadPoolExecutor(max_workers=150)` y sincroniza la interfaz mediante `root.after()` para evitar bloqueos del hilo principal.

---

## 🏗️ Arquitectura y Flujo de Componentes

```mermaid
graph TD
    UI[🖥️ Interfaz Tkinter\n<i>gui/main_window.py</i>] -->|Despacha Hilo de Escaneo| POOL[⚡ ThreadPoolExecutor - 150 Workers]
    
    subgraph Core Engine [Capa de Red y Análisis]
        POOL -->|Handshake TCP| SCAN[🔌 Escáner de Sockets\n<i>core/scanner.py</i>]
        SCAN -->|Socket Reutilizado| BANNER[🏷️ Banner Grabber & Sonda HTTP\n<i>core/banner.py</i>]
        BANNER -->|Datos de Banner y Puerto| VULN[⚠️ Matcher de CVEs y Firmas\n<i>core/vuln_db.py</i>]
        POOL -->|IP Objetivo| GEO[🌍 Geolocalización OSINT & Filtro RFC 1918\n<i>core/geo.py</i>]
    end
    
    subgraph Persistencia y Reportes [Capa de Datos]
        VULN --> DB[(💾 Base de Datos SQLite\n<i>db/history.py</i>)]
        GEO --> DB
        DB -->|Cálculo de Deriva: Nuevos vs Cerrados| DIFF[📊 Análisis Diferencial de Puertos]
        VULN --> REP[📑 Generador Multi-Formato Anti-XSS\n<i>core/reporter.py</i>]
        GEO --> REP
    end

    REP --> OUT[📄 Reportes HTML / JSON / TXT]
    DIFF --> UI
    SCAN -->|Progreso vía root.after| UI
```

---

## 📁 Estructura del Repositorio

```text
netaudit/
├── core/                   # Capa de red, lógica de análisis y reportes
│   ├── banner.py           # Extracción pasiva/activa de banners y sondas HTTP
│   ├── geo.py              # Geolocalización OSINT con filtro de IPs privadas
│   ├── reporter.py         # Síntesis de reportes con sanitización HTML
│   ├── scanner.py          # Motor concurrente de escaneo TCP por socket
│   └── vuln_db.py          # Base de conocimiento de vulnerabilidades y criticidad
├── db/                     # Persistencia relacional y motor de diffs
│   └── history.py          # Esquema SQLite, histórico de escaneos y análisis diferencial
├── gui/                    # Capa de presentación visual (Tkinter)
│   ├── main_window.py      # Ventana principal, control de workers y despacho a UI
│   ├── themes.py           # Paleta de colores y estilos visuales
│   └── widgets.py          # Componentes reutilizables y tarjetas métricas
├── tests/                  # Suite de pruebas automatizadas (Strict TDD)
│   ├── __init__.py
│   └── test_geo.py         # Pruebas unitarias para RFC 1918, loopback y OSINT
├── main.py                 # Punto de entrada de la aplicación
├── README.md               # Documentación y especificaciones técnicas
└── .gitignore              # Exclusión de bytecode, temporales y bases de datos locales
```

---

## ⚡ Inicio Rápido

### Requisitos Previos
* **Python 3.8+** (Probado y validado en Python 3.13)
* No requiere instalación de paquetes externos mediante `pip`.

### Ejecución de la Aplicación

```bash
# 1. Clonar el repositorio
git clone https://github.com/Jvske-max/NetAuditPro.git
cd NetAuditPro

# 2. Ejecutar la aplicación
python3 main.py
```

---

## 🧪 Pruebas Automatizadas (TDD)

El proyecto sigue una metodología de desarrollo guiado por pruebas (**Test-Driven Development - TDD**) utilizando el framework nativo `unittest`.

Para ejecutar toda la suite de pruebas:

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
```

---

## 🔒 Seguridad y Diseño Defensivo

1. **Mitigación de Stored XSS:** Cualquier banner recolectado de la red se trata como entrada no confiable (*tainted input*). `core/reporter.py` aplica `html.escape()` previo a la renderización en las tablas HTML.
2. **Control de Recursos y Timeouts Estrictos:** Conexiones socket limitadas a 0.5s y llamadas a la API limitadas a 3.0s para evitar agotamiento de descriptores de archivos (*FD exhaustion*) y bloqueos.
3. **Integridad Transaccional:** Las consultas en `db/history.py` utilizan gestores de contexto (`with sqlite3.connect(...)`) para garantizar atomicidad y prevenir condiciones de carrera entre hilos.

---

## 📜 Licencia

Distribuido bajo la Licencia **MIT**. Consulte el archivo `LICENSE` para más información.
