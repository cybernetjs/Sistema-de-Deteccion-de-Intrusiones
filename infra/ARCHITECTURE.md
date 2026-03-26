# Arquitectura IDS

- windows_live_capture.ps1 -> live_input_ipv4.ndjson
- processing-rust -> NATS subject ids.events
- analytics-python -> NATS subject ids.enriched
- alerting-go -> /alerts y Elasticsearch index ids-alerts
- backend-go -> /api/alerts y /health
- dashboard-node -> UI React
