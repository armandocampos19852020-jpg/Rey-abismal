# CI y auditoría local de Copilot CLI

## Integración continua

`.github/workflows/ci.yml` valida las solicitudes de cambios dirigidas a
`main`. Omite ejecuciones cuando todos los cambios son documentación o
licencias, cancela ejecuciones anteriores del mismo PR y limita cada trabajo a
10 minutos. El caché de pip usa `requirements.txt`; el caché de npm solo se
activa si existe un `package-lock.json`. Los registros de validación se
conservan como artefacto durante 3 días únicamente cuando el trabajo falla.

## Hook de auditoría

Copilot CLI carga `.github/hooks/copilot-audit.json` como configuración de
repositorio y ejecuta `pre-tool-policy.sh` antes de cada herramienta. El hook
registra eventos JSONL localmente en
`.github/hooks/logs/audit.jsonl`, directorio ignorado por Git y protegido con
permisos `700`; el archivo se limita a `600`. Los valores sensibles conocidos
se sustituyen antes de guardar el evento. `AUDIT_FLAG` puede incluir
`HIGH_RISK_SYSTEM`, `HIGH_RISK_INFRA` y/o `HIGH_RISK_DATABASE`.

El hook es solo de observación: no bloquea comandos y sale con código cero.
La redacción protege la copia del registro, no el comando que Copilot recibe o
ejecuta. No uses esta bitácora como control de acceso ni introduzcas secretos o
datos personales reales en sesiones de Copilot.
