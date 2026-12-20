import http from "k6/http";
import { check, sleep } from "k6";

const BASE_URL = __ENV.BASE_URL || "http://localhost:8000";

export const options = {
  scenarios: {
    normal_traffic: {
      executor: "constant-vus",
      vus: 10,
      duration: "30s",
      exec: "normalTraffic",
    },
    brute_force_burst: {
      executor: "ramping-vus",
      startVUs: 0,
      stages: [
        { duration: "5s", target: 20 },
        { duration: "15s", target: 20 },
        { duration: "5s", target: 0 },
      ],
      exec: "bruteForceBurst",
    },
    ddos_batch_burst: {
      executor: "ramping-vus",
      startVUs: 0,
      stages: [
        { duration: "5s", target: 15 },
        { duration: "15s", target: 30 },
        { duration: "5s", target: 0 },
      ],
      exec: "ddosBatchBurst",
    },
  },
  thresholds: {
    http_req_duration: ["p(95)<200"],
    http_req_failed: ["rate<0.50"], // 403s expected once attacker IPs are blocked
  },
};

const JSON_HEADERS = { "Content-Type": "application/json" };

export function normalTraffic() {
  const ip = `198.51.100.${(__VU % 50) + 1}`;
  const payload = JSON.stringify({
    source_ip: ip,
    endpoint: "/api/v1/items",
    method: "GET",
    status_code: 200,
    user_agent: "Mozilla/5.0",
  });

  const res = http.post(`${BASE_URL}/api/v1/events`, payload, {
    headers: JSON_HEADERS,
  });
  check(res, {
    "normal event accepted": (r) => r.status === 202,
  });
  sleep(0.2);
}

export function bruteForceBurst() {
  const attackerIp = `203.0.113.${(__VU % 5) + 1}`;
  const payload = JSON.stringify({
    source_ip: attackerIp,
    endpoint: "/login",
    method: "POST",
    status_code: 401,
    user_agent: "hydra/9.0",
    payload_snippet: "username=admin&password=123",
  });

  const res = http.post(`${BASE_URL}/api/v1/events`, payload, {
    headers: JSON_HEADERS,
  });
  check(res, {
    "brute force accepted or blocked": (r) => r.status === 202 || r.status === 403,
  });
  sleep(0.05);
}

export function ddosBatchBurst() {
  const botIp = `203.0.113.${100 + (__VU % 10)}`;
  const events = [];
  for (let i = 0; i < 25; i++) {
    events.push({
      source_ip: botIp,
      endpoint: `/api/v1/resource/${i}`,
      method: "GET",
      status_code: 200,
      user_agent: "k6-ddos-sim/1.0",
    });
  }

  const res = http.post(
    `${BASE_URL}/api/v1/events/batch`,
    JSON.stringify({ events }),
    { headers: JSON_HEADERS }
  );
  check(res, {
    "batch accepted": (r) => r.status === 202,
  });
  sleep(0.05);
}
