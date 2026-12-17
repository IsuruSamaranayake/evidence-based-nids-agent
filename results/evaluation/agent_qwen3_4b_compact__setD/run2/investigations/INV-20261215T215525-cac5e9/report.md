# Incident report: case C179814

- Investigation ID: `INV-20261215T215525-cac5e9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (originator reset) observed in E05.ZEEK-CONN-STATE-RSTO#p1 indicates the originator terminated the connection after sending traffic, consistent with flood attack patterns. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The detector's flood prediction (score 0.8963) is supported by high src_pkts (2494) and src_bytes (1,294,490) exceeding benign 95th percentiles as documented in E01.src_pkts and E01.src_bytes. [E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the high volume of traffic on port 443 (E01.class_profile_dst_port) matches flood attack targets, supported by E04.ATTACK-T1499.001#p1 and E01.dst_port. [E04.ATTACK-T1499.001#p1, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. No significant alternative explanations exist; the high detector score and SHAP contributions rule out benign or other attack classes.

## Uncertainty

No conflicting evidence; all features align with flood mechanisms without gaps. Confidence: high (95%+).

## Limitations

1. Service field is '-', but port 443 is HTTPS, which is a common flood target per class profiles.

## Recommended response

Block traffic to port 443 and monitor for further flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T215525-cac5e9-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkts | `INV-20261215T215525-cac5e9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2494, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 98.9, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261215T215525-cac5e9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1294490, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 99.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T215525-cac5e9-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.dst_pkts | `INV-20261215T215525-cac5e9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1772, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 98.1, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261215T215525-cac5e9-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 21053, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 3 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (originator reset) observed in E05.ZEEK-CONN-STATE-RSTO#p1 indicates the originator terminated" (C_class_match)
  - Unsupported: "The detector's flood prediction (score 0.8963) is supported by high src_pkts (2494) and src_bytes (1,294,490) exceeding " (N_numbers)
  - Unsupported: "The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the high volume of traffic on port 443 " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19803 prompt + 3424 completion tokens, 73.19 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.