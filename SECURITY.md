# Política de Seguridad (`SECURITY.md`)

## Versiones soportadas

| Versión | Estado |
| :--- | :--- |
| `1.0.x` | Soportada |

## Qué reportar por este canal
- **Vulnerabilidades en el propio toolkit** (por ejemplo: evasión de límites anti-zip-bomb, manejo inseguro de rutas/symlinks, denegación de servicio en el parser o fuga inadvertida de archivos en modo `--vt`).
- **Falsos negativos de seguridad** en cualquiera de las 3 capas de `audit-artifact` o en la detección de IoCs de `scan-system`, acompañados de una muestra sintética e inofensiva que reproduzca el problema.

> No envíes malware activo ni archivos confidenciales de terceros. Utiliza muestras sintéticas y benignas que demuestren el patrón técnico.

## Cómo reportar de forma privada
Puedes usar cualquiera de estos dos canales (se recomienda el primero para seguimiento estructurado):

1. **GitHub Private Vulnerability Reporting:** abre un aviso privado en [https://github.com/trentor2000/ai-agent-guard/security/advisories/new](https://github.com/trentor2000/ai-agent-guard/security/advisories/new).
2. **Correo electrónico directo:** escribe a **cs@marioalvarado.com.mx** con el asunto `[SECURITY] ai-agent-guard: <resumen breve>`.

Por favor, incluye:
- Versión de `ai-agent-guard`, versión de Python y sistema operativo.
- Descripción técnica del fallo o falso negativo.
- Pasos reproducibles mínimos o prueba de concepto sintética.

## Qué esperar
- Confirmación de recepción en un plazo razonable según disponibilidad del mantenedor.
- No abras un Issue público ni divulgues detalles explotables hasta coordinar la corrección.
- Para auditorías de seguridad en equipos o entornos empresariales (fuera de vulnerabilidades de este repositorio), utiliza el canal profesional en [MarioAlvarado.com.mx](https://marioalvarado.com.mx).
