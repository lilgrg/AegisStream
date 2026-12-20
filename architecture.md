# Project Design Document: AegisStream

**Subtitle:** Real-Time Distributed Threat Detection & SIEM Ingestion Engine  
**Tech Stack:** Python 3.11+, FastAPI, gRPC (Protobuf), Apache Kafka, Redis, PostgreSQL, Docker, Kubernetes, OpenTelemetry, Prometheus, Grafana, GitHub Actions, k6

---

## 1. Executive Summary

AegisStream is a high-throughput, event-driven Security Information and Event Management (SIEM) and automated Intrusion Prevention System (IPS). It ingests real-time telemetry logs from distributed web servers and edge agents, evaluates threat risk via low-latency gRPC microservices, detects stateful attack patterns (credential stuffing, brute force, endpoint scanning) via Kafka and Redis stream processing, and automatically mitigates malicious IPs at the edge in sub-millisecond time.

### Core Objectives
* **High-Throughput Ingestion:** Sustain 25,000+ security events/minute (~417 events/sec baseline, 5,000+ events/sec burst) with 99.95% availability and `<20ms` p95 ingestion latency.
* **Real-Time Threat Mitigation:** Detect and block brute-force, reconnaissance, and volumetric attacks within `<500ms` of threshold breach.
* **Zero Database Bottlenecks:** Offload hot-path IP reputation checks, rate-limiting counters, and SOC query caching from PostgreSQL using a multi-layer Redis + in-memory cache.
* **Full Production Observability:** End-to-end OpenTelemetry distributed tracing (propagated across HTTP → gRPC → Kafka → Worker), structured JSON logging, Prometheus metrics, and Kubernetes Horizontal Pod Autoscaling (HPA) validated under k6 DDoS load simulations.

---

## 2. System Architecture & Data Flow

```text
[Edge Agents / Web Servers]
           │  HTTPS (JSON)
           ▼
   ┌───────────────┐   L1 TTLCache (5s)    ┌─────────────────────────┐
   │ ingestion-api │◄─────────────────────►│ Redis (L2 Cache)        │
   │   (FastAPI)   │   Pub/Sub Invalidate  │ - blocklist:<ip> (TTL)  │
   └───────┬───────┘                       │ - alerts query cache    │
           │                               └───────────▲─────────────┘
           │ gRPC (HTTP/2, Batch/Async)                │
           ▼                                           │
   ┌───────────────────┐                               │
   │ threat-intel-grpc │ (CIDR Radix Tree + RE2)       │
   └───────┬───────────┘                               │
           │                                           │
           │ Async Produce (key=source_ip)             │
           ▼                                           │
   ┌───────────────┐                                   │
   │ Apache Kafka  │ (raw-security-events + DLQ)       │
   └───────┬───────┘                                   │
           │ Consumer Group                            │
           ▼                                           │
   ┌──────────────────┐   Sliding/Tumbling Windows     │
   │ detection-worker │───────────────────────────────►┘
   └───────┬──────────┘                                ▲
           │ Batch/Deduped Incident Inserts            │
           ▼                                           │
   ┌───────────────┐   ai-triage-events   ┌────────────┴──────┐
   │  PostgreSQL   │◄─────────────────────│  ai-triage-agent  │
   └───────────────┘   metadata + block   │  (LLM + Heuristic)│
                                          └───────────────────┘
```

### Step-by-Step Request Lifecycle
1. **Trusted IP Extraction & Edge Filtering (<2ms):**
   * `ingestion-api` extracts `source_ip` using trusted-proxy rules (only honoring `X-Forwarded-For` from configured ingress CIDRs to prevent IP-spoofing bypasses) and checks an allowlist (`cidr_allowlist`) for internal/health-check traffic.
   * It checks the L1 in-memory `TTLCache` backed by Redis (`blocklist:<ip>`). Known attackers are rejected immediately (`403 Forbidden`) without touching downstream services.
2. **Low-Latency Threat Scoring (gRPC with Circuit Breaker):**
   * For high-risk endpoints (e.g., `/login`, `/admin`, `/api/auth/*`), FastAPI calls `RiskScorer.EvaluateEventsBatch` (or bounded concurrent `EvaluateEvent` calls with a strict `5ms–10ms` timeout).
   * Protected by a **circuit breaker**: if `threat-intel-grpc` is degraded or times out, `ingestion-api` fails open (attaching `risk_score = -1` / `INTEL_UNAVAILABLE`) and still streams the event to Kafka so ingestion availability is preserved.
3. **Decoupled Event Streaming (Kafka + Backpressure):**
   * Validated events are serialized and produced asynchronously to `raw-security-events` (partitioned by `source_ip` for strict per-attacker ordering, `acks=1`, `linger.ms=5`, `compression=lz4`).
   * Returns `202 Accepted` once enqueued. If the producer's bounded memory buffer is full (Kafka backpressure), the API returns `429 Too Many Requests` / `503 Service Unavailable` rather than dropping events silently.
4. **Stateful Anomaly Detection (Redis + Worker):**
   * `detection-worker` instances consume partitions in parallel, updating Redis window structures.
   * When a rule triggers, the worker sets `blocklist:<ip>` in Redis with a configurable TTL (e.g., `EX 900` for 15 minutes, preventing permanent lockouts from dynamic IPs), publishes an invalidation event on Redis Pub/Sub (`aegis:cache:invalidate`) so all `ingestion-api` pods evict the IP from L1 immediately, and inserts an incident record into PostgreSQL (guarded by a short `alert_cooldown:<ip>:<rule>` key to prevent duplicate rows from in-flight Kafka lag).
   * Poison-pill messages or transient failures after retries are routed to `raw-security-events-dlq`.

---

## 3. Microservices Breakdown

### Service A: `ingestion-api` (FastAPI)
* **Role:** Public-facing asynchronous REST API for log ingestion and SOC alert querying.
* **Key Endpoints:**
  * `POST /api/v1/events` — Single security event ingestion.
  * `POST /api/v1/events/batch` — High-throughput bulk log ingestion (up to 500 events/request).
  * `GET /api/v1/alerts` — Paginated, filtered security incidents for SOC analysts (cached in Redis).
  * `GET /health` & `GET /metrics` — Kubernetes liveness/readiness probes and Prometheus metrics.

### Service B: `threat-intel-grpc` (Python gRPC)
* **Role:** High-speed internal risk scoring engine using Protobuf over HTTP/2.
* **Implementation Notes:**
  * **CIDR Matching:** Uses an in-memory radix tree (e.g., `pytricia`) for $O(\text{prefix})$ lookups against Tor exit nodes and threat feeds, refreshed periodically from Redis/object storage.
  * **Payload Inspection:** Uses linear-time regex (`google-re2`) for SQLi/XSS signatures to eliminate ReDoS (catastrophic backtracking) risks.
* **Protobuf Contract (`threat_intel.proto`):**

```protobuf
syntax = "proto3";
package threatintel;

service RiskScorer {
  rpc EvaluateEvent (EventRequest) returns (RiskResponse);
  rpc EvaluateEventsBatch (BatchEventRequest) returns (BatchRiskResponse);
}

message EventRequest {
  string event_id = 1;
  string source_ip = 2;
  string endpoint = 3;
  string user_agent = 4;
  string payload_snippet = 5;
}

message BatchEventRequest {
  repeated EventRequest events = 1;
}

message RiskResponse {
  string event_id = 1;
  int32 risk_score = 2;        // 0 - 100
  bool is_malicious = 3;
  repeated string tags = 4;    // e.g., ["TOR_EXIT_NODE", "SQLI_PATTERN"]
}

message BatchRiskResponse {
  repeated RiskResponse results = 1;
}
```

### Service C: `detection-worker` (Kafka Consumer + Redis Engine)
* **Role:** Real-time stream processor executing stateful detection rules:
  1. **Rule 1 — Credential Stuffing / Brute Force:** Redis Sorted Set (`ZADD` with Unix timestamp score and unique `event_id` member to prevent same-second overwrites + `ZREMRANGEBYSCORE` + `EXPIRE`). Triggers if `failed_login_count >= 10` within `60s`.
  2. **Rule 2 — Reconnaissance / API Scraping:** Redis HyperLogLog (`PFADD` / `PFCOUNT`) per IP in `10s` tumbling buckets (`hll:<ip>:<bucket>` with `EXPIRE 20`). Triggers if distinct endpoints accessed `>= 25`.
  3. **Rule 3 — Volumetric DDoS Spike:** Fixed-window counter (`INCR` + `EXPIRE 10`) triggering if requests exceed `200 req / 10s` from a single IP.

---

### Service D: `ai-triage-agent` (Autonomous AI Threat Triage & Response)
* **Responsibilities:**
  * Consumes alert events from Kafka topic `ai-triage-events` (`AIOKafkaConsumer`, manual offset commit).
  * Analyzes alert context + `payload_snippet` using an async LLM call (`LLM_API_URL`, `LLM_API_KEY`, `LLM_MODEL` via `httpx`) with a deterministic heuristic fallback when `LLM_API_KEY` is unset.
  * Enriches `security_alerts.metadata` in PostgreSQL with `ai_verdict` (`malicious` | `suspicious` | `benign`), `ai_confidence`, and `ai_summary`.
  * **Autonomous Response:** When `ai_verdict == "malicious"` and `ai_confidence >= 0.85`, extends `blocklist:<ip>` TTL in Redis (`EX 86400`), publishes `aegis:cache:invalidate`, and adds `<ip>/32` to `aegis:threat_feed:cidrs`.
* **SOC Copilot (`POST /api/v1/copilot/ask`):** Exposed on `ingestion-api` to query recent `security_alerts` from PostgreSQL and summarize them via LLM or deterministic fallback.

---

## 4. Database & Caching Strategy

### PostgreSQL Schema (Partitioned & Indexed)

```sql
CREATE TABLE security_alerts (
    alert_id UUID DEFAULT gen_random_uuid(),
    source_ip INET NOT NULL,
    rule_triggered VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    risk_score INT NOT NULL,
    event_count INT NOT NULL,
    metadata JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (alert_id, created_at)
) PARTITION BY RANGE (created_at);

-- Composite index for SOC analyst dashboard filtering
CREATE INDEX idx_alerts_ip_severity_time 
ON security_alerts (source_ip, severity, created_at DESC);
```

* **Partition Lifecycle:** Managed via `pg_partman` (or a scheduled cron job) to pre-create daily/monthly partitions ahead of time and detach/archive partitions older than the retention window (e.g., 90 days) without `DELETE` bloat.

### Multi-Layer Caching Strategy
* **L1 Cache (In-Process Memory):** `cachetools.TTLCache` (5-second TTL) inside each FastAPI pod to absorb extreme DDoS bursts without network hops, invalidated immediately via Redis Pub/Sub on new blocks.
* **L2 Cache (Distributed Redis):**
  * `blocklist:<ip>` keys with TTL (auto-expiring bans).
  * `alert_cooldown:<ip>:<rule>` keys (`EX 60`) to suppress duplicate incident writes during Kafka lag.
  * Query result cache for `GET /api/v1/alerts` with randomized TTL jitter (`30s ± 5s`) to prevent cache stampedes.

---

## 5. Repository Structure

```text
aegis-stream/
├── services/
│   ├── ingestion-api/          # FastAPI gateway, L1/L2 cache, Kafka producer
│   ├── threat-intel-grpc/      # gRPC server, CIDR radix tree, RE2 signatures
│   ├── detection-worker/       # Kafka consumer, Redis rule engine, Postgres writer
│   └── ai-triage-agent/        # Kafka consumer, LLM/heuristic triage, autonomous response
├── shared/
│   ├── proto/                  # threat_intel.proto & generated Python stubs
│   └── observability/          # OpenTelemetry, Prometheus, structured JSON logging
├── infra/
│   ├── docker-compose.yml      # Local dev stack (Kafka, Redis, Postgres, OTel, Grafana)
│   ├── k8s/                    # Deployments, Services, HPA, Ingress manifests
│   └── db/                     # PostgreSQL migrations & partition setup
├── tests/
│   ├── unit/                   # Service-level unit tests
│   ├── integration/            # End-to-end Kafka + Redis + Postgres tests
│   └── load/                   # k6 DDoS & throughput simulation scripts
├── .github/workflows/          # CI/CD: lint, test, proto-check, Docker build
└── architecture.md
```
