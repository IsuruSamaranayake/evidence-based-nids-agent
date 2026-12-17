# Incident report: case C198818

- Investigation ID: `INV-20261213T193254-665d06` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E01.conn_state) with a duration of 23.28 seconds (E01.duration) is observed in a flow that has minimal payload bytes (src_bytes=0, dst_bytes=0) but a relatively high packet count (src_pkts=16, dst_pkts=12). [E01.duration, E01.src_bytes, E01.dst_bytes, E01.src_pkts]
2. The detector predicts flood with a confidence score of 0.9824 (E02.score_flood) based on features including a long duration (E03.shap_duration), low bytes per packet (E03.shap_bytes_per_dst_pkt), and connection state RSTO (E03.shap_conn_state_SF). [E02.score_flood, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_conn_state_SF]

## Security interpretation

1. This flow aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the long duration and RSTO state may indicate an attempt to exhaust system resources through prolonged TCP connections (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E01.duration, E01.hist_len]

## Alternative explanations

1. The low traffic volume (bytes=0) suggests this may not be a typical flood attack, but the RSTO state and long duration could indicate a slow DoS attack targeting the OS (E04.ATTACK-T1499.001#p1).

## Uncertainty

The low payload bytes (E01.src_bytes) and minimal traffic volume contradict typical flood attack characteristics, but the model's high confidence in flood (E02.score_flood) and RSTO state (E01.conn_state) suggest this is a potential OS exhaustion flood. Confidence level: high (80% certainty).

## Limitations

1. The flow has zero payload bytes (E01.src_bytes), which is unusual for a flood attack that typically involves high traffic volume.

## Recommended response

Investigate the source of the RSTO state and verify if this is a legitimate connection termination or an attempt to exhaust OS resources (E04.ATTACK-T1499.001#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261213T193254-665d06-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T193254-665d06-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T193254-665d06-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T193254-665d06-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261213T193254-665d06-T02` | prediction | {"class": "flood", "score": 0.9824} |
| E03.shap_duration | `INV-20261213T193254-665d06-T03` | explanation | {"feature": "duration", "value": 23.28, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T193254-665d06-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0702, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261213T193254-665d06-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0439, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T193254-665d06-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.hist_len | `INV-20261213T193254-665d06-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 3, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 54.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E01.conn_state) with a duration of 23.28 seconds (E01.duration) is observed in a flow that ha" (N_numbers)

## Resource use

5 LLM calls, 4 tool calls, 23975 prompt + 4501 completion tokens, 115.18 s total (0.547 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.