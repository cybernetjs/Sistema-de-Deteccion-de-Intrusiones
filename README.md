# Plataforma IDS Hibrida (C + Rust + Python + Go + Node + Elasticsearch)

Arquitectura base para auditorias y bug bounty con enfoque en rendimiento y modularidad.

## Arranque rapido (Docker)
```bash
docker compose up -d --build
```

## Modo REAL en Windows
Requisitos:
- Docker Desktop en ejecucion.
- PowerShell 5+.

Arranque recomendado:
```powershell
powershell -ExecutionPolicy Bypass -File .\infra\scripts\start_real_ids.ps1
```

Arranque manual:
```powershell
powershell -ExecutionPolicy Bypass -File .\infra\scripts\windows_live_capture.ps1
```

En otra terminal:
```bash
docker compose up -d --build
```

## Servicios
- API backend: http://localhost:8080
- Alerting service: http://localhost:8090
- Dashboard: http://localhost:3000
- Elasticsearch: http://localhost:9200
- NATS: nats://localhost:4222

## Seguridad basica (dev)
- Puertos expuestos solo en 127.0.0.1.
- CORS restringido por CORS_ALLOW_ORIGIN.
- No subir .env ni infra/data/*.ndjson.
- Elasticsearch sin auth en este laboratorio.
- Servicios propios con `no-new-privileges` y `cap_drop: [ALL]`.
- No se usan contenedores `privileged` ni montajes de rutas del sistema de Windows.

## Checklist antes de subir a GitHub
1. Limpiar datos locales:
```powershell
Remove-Item .\infra\data\*.ndjson -Force -ErrorAction SilentlyContinue
Remove-Item .\.env -Force -ErrorAction SilentlyContinue
```
2. Verificar stack:
```powershell
docker compose up -d --build
docker compose ps
curl http://localhost:8080/health
```

Comprobar que no quedaron datos locales de esta PC:
```powershell
Get-ChildItem .\infra\data
```

Debe quedar solo `.gitkeep` y `rules.ids`.
3. Apagar:
```powershell
docker compose down
```
