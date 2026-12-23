# ai-agent-guard

[![Licencia: GPL v3](https://img.shields.io/badge/Licencia-GPLv3-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](pyproject.toml)
[![Dependencias: 0](https://img.shields.io/badge/Dependencias%20runtime-0%20(stdlib)-brightgreen.svg)](pyproject.toml)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Apoyar-FFDD00.svg?logo=buy-me-a-coffee&logoColor=white)](https://www.buymeacoffee.com/trentor2000)

Herramientas defensivas locales, de solo lectura y sin dependencias externas en tiempo de ejecución para usuarios y equipos que operan agentes de IA. La CLI funciona en **Linux, Windows y macOS**; los instaladores de menú contextual son para **Linux (Nautilus)** y **Windows (Explorador)**, y el wrapper de shell está orientado a **`zsh`**.

---

## 1. Qué resuelve este kit

Verificar únicamente el hash **SHA-256** de un entregable o paquete de agente de IA no basta: un archivo recién generado o ligeramente rellenado con cientos de kilobytes repetitivos produce un hash inédito en antivirus tradicionales, y un `SKILL.md` o `package.json` perfectamente válido a simple vista puede ocultar inyecciones invisibles para LLM (Unicode Tags, controles bidireccionales Trojan Source), *Zip Slip* o hooks de instalación automática (`postinstall`, `.git/hooks`).

`ai-agent-guard` cubre tres frentes concretos con **0 dependencias externas** (solo librería estándar de Python 3.9+):

1. **Revisor pasivo de IoC (`scan-system`):** Inspecciona en modo estrictamente de solo lectura carpetas de agentes (`.agents`, `.claude`, `.cursor`, `.codex`, `.gemini`, `.windsurf`, `.cline`, `.opencode`), referencias sospechosas (`-kit`, `surge.sh`), rastro exacto `node_modules/@tsconfig/strictest/index.js`, historial de shell (`npx skills`, `skills.sh`, `surge.sh`) y presencia de `dxgibudget.exe` o `icmhost.exe` en montajes Windows/WSL (`/mnt/c/`). Nunca ejecuta scripts ni lee archivos `SKILL.md` completos.
2. **Auditor estático de artefactos en 3 capas (`audit-artifact`):**
   - **Capa 1 (Identidad):** Calcula SHA-256 local y ofrece consulta opcional a VirusTotal (`--vt` + `VT_API_KEY`) enviando **únicamente el hash**, jamás el archivo.
   - **Capa 2 (Inspección en memoria con límites PCC):** Analiza archivos, carpetas, `.zip`, `.tar`, `.tar.gz` y `.tgz` sin extraer a disco. Aplica límites duros anti-zip-bomb (máximo 2.000 miembros, 100 MB descomprimidos acumulados, ratio `<= 100:1` y 2 MB por archivo de texto) y detecta *magic bytes* ejecutables (`MZ`, `ELF`, `Mach-O`), *Path Traversal* (Zip Slip), hooks en `package.json`, git hooks activos y relleno anti-hash `>= 512 KB`.
   - **Capa 3 (Inyecciones ocultas para LLM):** Detecta Unicode Tags (`U+E0000–U+E007F`), controles bidireccionales Trojan Source y exceso de caracteres de ancho cero.
3. **Hardening operativo (`hardening/`):** Reglas listas para `~/.gemini/config/rules/`, `GEMINI.md` / `AGENTS.md`, encabezado para sesiones efímeras en la nube y wrapper fail-closed para `zsh` (`npx_guard.zsh`) que bloquea `npx skills` / `skills.sh` / `surge.sh` en shells no interactivas y exige confirmación `y/N` en terminal humana.

---

## 2. Instalación rápida

### Opción A: CLI con Python 3.9+ (Linux / Windows / macOS)

Instalación directa desde GitHub:
```bash
pip install git+https://github.com/trentor2000/ai-agent-guard.git
ai-agent-guard --version
```

O clonando el repositorio (necesario también para las Opciones B y C):
```bash
git clone https://github.com/trentor2000/ai-agent-guard.git
cd ai-agent-guard
pip install .
ai-agent-guard --version
```
También puedes ejecutarlo sin instalar en el entorno global:
```bash
PYTHONPATH=src python3 -m ai_agent_guard.cli --help
```

### Opción B: Menú contextual (clic derecho) en Linux (Nautilus + `zenity`)
Desde la carpeta del repositorio clonado ([`install_nautilus.sh`](installers/linux/install_nautilus.sh)):
```bash
chmod +x installers/linux/install_nautilus.sh installers/linux/uninstall_nautilus.sh
./installers/linux/install_nautilus.sh
```
Para desinstalar limpiamente ([`uninstall_nautilus.sh`](installers/linux/uninstall_nautilus.sh)):
```bash
./installers/linux/uninstall_nautilus.sh
```

### Opción C: Menú contextual (clic derecho) en Windows (sin permisos de administrador)
Desde la carpeta del repositorio clonado ([`install_explorer.ps1`](installers/windows/install_explorer.ps1)):
```powershell
powershell -ExecutionPolicy Bypass -File .\installers\windows\install_explorer.ps1
```
Instala en `%LOCALAPPDATA%\ai-agent-guard` y registra las entradas en `HKCU`. Para desinstalar ([`uninstall_explorer.ps1`](installers/windows/uninstall_explorer.ps1)):
```powershell
powershell -ExecutionPolicy Bypass -File .\installers\windows\uninstall_explorer.ps1
```

### Reglas de hardening y wrapper de shell
- Copia [`hardening/security-hardening.md`](hardening/security-hardening.md) en `~/.gemini/config/rules/` o inclúyelo en el `GEMINI.md` / `AGENTS.md` de tus repositorios.
- En `zsh`, copia [`hardening/shell/npx_guard.zsh`](hardening/shell/npx_guard.zsh) a `~/.local/share/ai-agent-guard/npx_guard.zsh` y añade al final de tu `~/.zshrc` (carga condicional segura):
  ```zsh
  [[ -f "$HOME/.local/share/ai-agent-guard/npx_guard.zsh" ]] && source "$HOME/.local/share/ai-agent-guard/npx_guard.zsh"
  ```

### Entornos efímeros (VPS de Muse, Tareas en la nube y sandboxes)
Que una sesión ocurra en un contenedor o VPS temporal que se destruye al finalizar **no elimina el riesgo**. Siguen activos **3 vectores**:
1. **Exfiltración en ventana activa** de secretos cargados en la sesión.
2. **Secuestro de conectores o memoria persistente** (GitHub, correo, Drive, Slack).
3. **Entregables envenenados** que detonan al abrirse o ejecutarse en tu equipo local.

Para acotar esa superficie, pega el bloque `[POLÍTICA DE SESIÓN EFÍMERA]` de [`hardening/ephemeral-session-policy.md`](hardening/ephemeral-session-policy.md) al inicio de la tarea y audita siempre el entregable con `ai-agent-guard audit-artifact` antes de extraerlo o publicarlo manualmente.

---

## 3. Ejemplos de uso y códigos de salida

```bash
# Revisión pasiva del sistema (por defecto $HOME y /mnt/c si existe)
ai-agent-guard scan-system

# Silenciar un falso positivo -kit verificado (repetible)
ai-agent-guard scan-system --exclude data-agent-kit

# Revisión pasiva sobre una ruta específica en formato JSON
ai-agent-guard scan-system --root /ruta/a/revisar --json

# Auditoría estática de un archivo, carpeta, ZIP o TAR.GZ
ai-agent-guard audit-artifact ./descarga.zip

# Auditoría con verificación opcional en VirusTotal (solo se envía el hash SHA-256)
VT_API_KEY="tu_api_key" ai-agent-guard audit-artifact ./descarga.zip --vt
```

### Tabla de códigos de salida deterministas

| Código | Estado | Significado |
| :---: | :--- | :--- |
| `0` | **Limpio** | Sin hallazgos de advertencia ni críticos (puede incluir entradas `INFO`). |
| `1` | **Aviso** | Se detectaron señales de riesgo moderado o anomalías (`WARNING`), como historial con `npx skills`, rutas `-kit`, exceso de ancho cero o relleno repetitivo `>= 512 KB`. |
| `2` | **Crítico / Error** | Se detectó al menos un hallazgo crítico (`CRITICAL`) —como Unicode Tags, Trojan Source, Zip Slip, zip-bomb, binario oculto, hook `postinstall` o rastro `@tsconfig/strictest/index.js`— o el objetivo no existe / falló la lectura. |

---

## 4. Apoya el proyecto

Si `ai-agent-guard` te ahorró tiempo o te ayudó a frenar un artefacto sospechoso antes de ejecutarlo, puedes invitar un café para sostener el mantenimiento del proyecto:

[![Invítame un café en Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-Invitar%20un%20caf%C3%A9-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=white)](https://www.buymeacoffee.com/trentor2000)

---

## 5. Licencia y política de soporte

Este proyecto es **Software Libre** bajo la licencia **[GNU GPLv3](LICENSE)**. Tienes libertad para usarlo, estudiarlo, modificarlo y redistribuirlo bajo los términos de la GPLv3.

**Código libre, tiempo profesional:** el software se entrega *tal cual* (`AS IS`), sin garantía ni soporte técnico individual gratuito.
- Las correcciones de errores reproducibles y mejoras son bienvenidas vía **Pull Request** o **Issue reproducible** (ver [`SUPPORT.md`](SUPPORT.md)).
- No se atienden solicitudes personales de "revísame mi equipo" ni dudas sin contexto reproducible en Issues.
- Si tu empresa o equipo requiere **implementación, hardening de entornos de agentes, auditoría privada o capacitación**, contáctame directamente en **[MarioAlvarado.com.mx](https://marioalvarado.com.mx)**.
- Para reportar vulnerabilidades o falsos negativos de seguridad del propio toolkit, consulta [`SECURITY.md`](SECURITY.md).

Autor: **Mario Alvarado** ([@trentor2000](https://github.com/trentor2000)) · [MarioAlvarado.com.mx](https://marioalvarado.com.mx)
