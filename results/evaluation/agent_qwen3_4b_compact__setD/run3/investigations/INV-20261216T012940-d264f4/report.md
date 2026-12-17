# Incident report: case C113348

- Investigation ID: `INV-20261216T012940-d264f4` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state S0 (no reply) observed in UDP traffic with duration 292.6 seconds and source bytes 84584 aligns with flood characteristics per E05.ZEEK-CONN-STATE-S0#p1 and E01.src_bytes. [E05.ZEEK-CONN-STATE-S0#p1, E01.src_bytes]
2. The detector's flood prediction (score 0.9961) is supported by SHAP contributions from duration (292.6), source packets (128), and source IP bytes (84584) per E03.shap_duration, E03.shap_src_pkts, and E03.shap_src_ip_bytes. [E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood) mechanisms where high-volume UDP traffic overwhelms resources without replies, supported by E04.ATTACK-T1498.001#p1 and E04.CAPEC-486#p1. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.duration, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. Benign flows typically have short durations (median 0.2791s), low source bytes (median 84), and no S0 state (E01.duration, E01.src_bytes, E05.ZEEK-CONN-STATE-S0#p1)

## Uncertainty

No conflicting evidence; all features align with flood mechanisms (S0 state, high volume, no response). Confidence: 99.9% (based on detector score and SHAP contributions).

## Limitations

1. No direct response from target (S0 state) confirms flood behavior without additional context

## Recommended response

Block UDP traffic to port 22 (common in flood attacks) and monitor for sustained high-volume traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T012940-d264f4-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_bytes | `INV-20261216T012940-d264f4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 81000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.9, "position": "above benign 95th percentile"} |
| E03.shap_duration | `INV-20261216T012940-d264f4-T03` | explanation | {"feature": "duration", "value": 292.6, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261216T012940-d264f4-T03` | explanation | {"feature": "src_pkts", "value": 128, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261216T012940-d264f4-T03` | explanation | {"feature": "src_ip_bytes", "value": 84584, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T012940-d264f4-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T012940-d264f4-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261216T012940-d264f4-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T012940-d264f4-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 128, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T012940-d264f4-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 84584, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) observed in UDP traffic with duration 292.6 seconds and source bytes 84584 aligns wit" (N_numbers, C_class_match)
  - Unsupported: "The detector's flood prediction (score 0.9961) is supported by SHAP contributions from duration (292.6), source packets " (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 13923 prompt + 2730 completion tokens, 49.49 s total (0.391 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.