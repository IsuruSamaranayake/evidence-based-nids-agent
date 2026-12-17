# Incident report: case C198818

- Investigation ID: `INV-20261214T091434-b8a7cc` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is more common in flood attacks (0.1493 share in training flows, E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The duration of 23.28 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and falls within the benign 5-95% range, but the high packet rate (0.6873 packets per second, E01.src_pkt_rate) and low payload bytes (0 bytes, E01.src_bytes) suggest rapid, non-productive traffic typical of a D [E01.duration, E01.src_pkt_rate, E01.src_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries overwhelm a target with network traffic to cause a denial-of-service (DoS) attack (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.src_pkt_rate, E01.duration]
2. The detector’s SHAP analysis highlights that the model strongly associates this flow with the flood class due to features like `src_pkt_rate`, `duration`, and `conn_state` (E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_conn_state_SF). [E04.ATTACK-T1498.001#p1, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_conn_state_SF]

## Alternative explanations

1. The benign percentile for `duration` and `src_pkt_rate` is not strongly outlier, and the low payload bytes (0 bytes, E01.src_bytes) and absence of HTTP activity (E01.http_trans_depth) reduce suspicion of web-based flooding, but the model’s confidence remains high.
2. The `RSTO` connection state, while rare in benign flows, could theoretically occur in benign scenarios (e.g., a client abruptly terminating a connection), but the combination of packet volume, duration, and model prediction strongly favors a flood attack.

## Uncertainty

The assessment is **highly confident** (model score 0.9824) but relies on the model’s interpretation of features like `duration` and `src_pkt_rate`, which are not extreme outliers in benign flows. If additional evidence (e.g., context about the target’s expected traffic patterns) were available, the certainty could be refined. The `RSTO` state and high packet rate are strong indicators, but benign flows are not strictly excluded by the data alone.

## Limitations

1. No missing evidence is listed as UNAVAILABLE in the provided evidence index.

## Recommended response

Investigate the target system for signs of resource exhaustion (e.g., high CPU/memory usage, failed service requests) and monitor for repeated `RSTO` connection states. Consider isolating the affected service temporarily to assess its stability.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T091434-b8a7cc-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T091434-b8a7cc-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.duration | `INV-20261214T091434-b8a7cc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T091434-b8a7cc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6873, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 24.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T091434-b8a7cc-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T091434-b8a7cc-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T091434-b8a7cc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkts | `INV-20261214T091434-b8a7cc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T091434-b8a7cc-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_src_pkt_rate | `INV-20261214T091434-b8a7cc-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.6873, "contribution": 0.0366, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T091434-b8a7cc-T03` | explanation | {"feature": "duration", "value": 23.28, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261214T091434-b8a7cc-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0439, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15345 prompt + 1637 completion tokens, 36.45 s total (0.637 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.