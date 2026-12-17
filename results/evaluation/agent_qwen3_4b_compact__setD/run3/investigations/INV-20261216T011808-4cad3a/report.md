# Incident report: case C080149

- Investigation ID: `INV-20261216T011808-4cad3a` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with score 0.9803 (E02.score_flood), but observed traffic shows minimal packets (8/6) and zero payload bytes (E01.src_bytes, E01.dst_bytes). [E02.score_flood, E01.src_bytes, E01.dst_bytes]
2. Connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates normal termination by originator, not attack behavior. [E05.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. Flood attacks (MITRE T1499.001, T1499.002) require high traffic volume to exhaust resources, but observed traffic has zero payload bytes (E01.src_bytes, E01.dst_bytes) and low packet count (E01.src_pkts, E01.dst_pkts), aligning with benign behavior (E01.duration, E01.src_pkts). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes, E01.src_pkts]

## Alternative explanations

1. Model misclassifies low-volume traffic as flood due to port 443 (E01.class_profile_dst_port) being common in flood profiles, but actual traffic characteristics are benign (E01.duration, E01.src_bytes).

## Uncertainty

Model predicts flood (E02.score_flood) but traffic shows minimal payload (E01.src_bytes, E01.dst_bytes) and RSTO termination (E05.ZEEK-CONN-STATE-RSTO#p1), which contradicts flood attack mechanisms (E04.ATTACK-T1499.001#p1). Confidence: low (human review required).

## Limitations

1. Model score (E02.score_flood) does not account for actual traffic volume (E01.src_bytes, E01.dst_bytes).

## Recommended response

Human review required to validate traffic behavior against flood attack patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T011808-4cad3a-T02` | prediction | {"class": "flood", "score": 0.9803} |
| E01.src_bytes | `INV-20261216T011808-4cad3a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T011808-4cad3a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T011808-4cad3a-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261216T011808-4cad3a-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261216T011808-4cad3a-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkts | `INV-20261216T011808-4cad3a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts flood with score 0.9803 (E02.score_flood), but observed traffic shows minimal packets (8/6) and ze" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 13726 prompt + 2563 completion tokens, 47.77 s total (0.41 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.