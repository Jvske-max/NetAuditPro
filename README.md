# 🛡️ NetAudit Pro v2.0
**Analizador de Tráfico, Vulnerabilidades y Geolocalización**

Proyecto final desarrollado para la línea de investigación: *Modelos, Métodos, Técnicas y Herramientas de Auditoría de Sistemas*.

## Características Principales
* **Escaneo Concurrente:** Uso de `ThreadPoolExecutor` para análisis de puertos en tiempo real sin bloquear la interfaz.
* **Fingerprinting y Análisis CVE:** Detección de servicios y comparación con una extensa base de datos local de firmas para identificar vulnerabilidades críticas (Zero-Days, Backdoors, versiones obsoletas).
* **Inteligencia OSINT:** Geolocalización automatizada de IPs públicas utilizando la librería nativa `urllib`.
* **Persistencia de Datos:** Historial de auditorías almacenado localmente mediante `SQLite3`, con capacidad de detectar cambios (Diff) entre escaneos para descubrir nuevos puertos abiertos.
* **Reportes Profesionales:** Exportación de evidencias en formatos HTML, JSON y TXT, sanitizadas contra ataques de Inyección (XSS).

## Arquitectura del Proyecto (Patrón Modular)
* `/core`: Motor de red optimizado (`scanner.py`, `banner.py`), bases de firmas (`vuln_db.py`), OSINT (`geo.py`) y generación de reportes seguros (`reporter.py`).
* `/gui`: Interfaces visuales, widgets y paletas de colores construidas con `Tkinter` puro (`main_window.py`, `widgets.py`, `themes.py`).
* `/db`: Lógica de persistencia de datos relacionales (`history.py`).

---

## ⚙️ Instrucciones de Ejecución

Este proyecto ha sido empaquetado de dos formas para facilitar su evaluación: a través del código fuente puro o mediante un binario ejecutable precompilado.

### Opción A: Ejecución del Binario (Aplicación Compilada)
Se ha generado un archivo ejecutable (Standalone) utilizando `PyInstaller` para evitar la necesidad de instalar dependencias de Python.
1. Navegue hasta la carpeta `/dist` ubicada en la raíz de este proyecto.
2. Localice el archivo ejecutable llamado `NetAuditPro` (o `NetAuditPro.exe` si está en Windows).
3. **Usuarios Linux/macOS:** Es posible que deba otorgar permisos de ejecución por primera vez. Abra una terminal en la carpeta `/dist` y ejecute:
   ```bash
   chmod +x NetAuditPro
   ./NetAuditPro
   
### Opción B: Ejecución desde el Código Fuente

Este proyecto sigue la filosofía Zero-Dependencies (no requiere pip install).

    Asegúrese de tener Python 3.8 o superior instalado.

    Abra una terminal en el directorio raíz del proyecto (netaudit/).

    Ejecute el archivo principal:
    
    python3 main.py