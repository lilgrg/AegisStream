# AegisStream — User Guide

**AegisStream** is a real-time distributed Security Information and Event Management (SIEM) and automated Intrusion Prevention System (IPS). It ingests telemetry logs from web servers and edge agents, scores threat risk in real time, detects stateful attack patterns (brute force, API scraping, volumetric DDoS), and automatically blocks malicious IPs at the edge.

---

## Prerequisites

- **Docker & Docker Compose** (for running the full stack)
- **Python 3.11+** (for running unit tests locally)
- **k6** *(optional, for running load/DDoS simulations)*

---

## Quick Start

Start all infrastructure (Redpanda/Kafka, Redis, PostgreSQL) and microservices (`ingestion-api`, `threat-intel-grpc`, `detection-worker`) from the project root:

```bash
docker compose -f infra/docker-compose.yml up --build
```

Once running, the `ingestion-api` gateway is available at `http://localhost:8000`.

Verify the service is healthy:
```bash
curl http://localhost:8000/health
```

---

## Using the API

### 1. Ingest a Single Security Event
`POST /api/v1/events`

```bash
curl -X POST http://localhost:8000/api/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "event_id": "evt-001",
    "source_ip": "203.0.113.10",
    "endpoint": "/login",
    "method": "POST",
    "status_code": 401,
    "user_agent": "Mozilla/5.0",
    "payload_snippet": "username=admin"
  }'
```
- Returns `202 Accepted` when queued for detection.
- Returns `403 Forbidden` if the client IP is currently on the blocklist.

> **Note on `source_ip`:** For security, `source_ip` in the request body or `X-Forwarded-For` header is only honored when the request originates from a configured `TRUSTED_PROXY_CIDRS` peer. Otherwise, AegisStream uses the actual network peer IP.

### 2. Ingest a Batch of Events (up to 500 per request)
`POST /api/v1/events/batch`

```bash
curl -X POST http://localhost:8000/api/v1/events/batch \
  -H "Content-Type: application/json" \
  -d '{
    "events": [
      {"event_id": "evt-002", "endpoint": "/admin", "status_code": 403},
      {"event_id": "evt-003", "endpoint": "/api/v1/users", "status_code": 200}
    ]
  }'
```

### 3. Query Security Alerts (SOC Dashboard)
`GET /api/v1/alerts`

Filter by `source_ip`, `severity` (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), `limit`, and `offset`:

```bash
curl "http://localhost:8000/api/v1/alerts?severity=HIGH&limit=20&offset=0"
```

### 4. Prometheus Metrics
`GET /metrics`

```bash
curl http://localhost:8000/metrics
```

---

## Automated Detection Rules

When any of the following rules trigger in `detection-worker`, the offending IP is automatically added to Redis `blocklist:<ip>` (15-minute TTL by default), an invalidation is broadcast to all `ingestion-api` pods, and an alert is recorded in PostgreSQL:

| Rule | Trigger Condition | Window |
| :--- | :--- | :--- |
| **Brute Force / Credential Stuffing** | `>= 10` failed logins (`401`/`403` on `/login` or `/api/auth`) | 60s sliding window |
| **Reconnaissance / API Scraping** | `>= 25` distinct endpoints accessed | 10s tumbling bucket |
| **Volumetric DDoS Spike** | `> 200` total requests from a single IP | 10s fixed window |

---

## Running Tests

### Unit Tests
```bash
.venv/bin/pytest tests/unit/ -v
```

### Load / DDoS Simulation (k6)
With the Docker Compose stack running:
```bash
k6 run tests/load/k6_ddos_sim.js
```
