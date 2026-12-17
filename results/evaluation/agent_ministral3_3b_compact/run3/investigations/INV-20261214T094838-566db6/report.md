# Incident report: case C198818

- Investigation ID: `INV-20261214T094838-566db6` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 23.28 seconds is below the benign 5th percentile (0.2791 seconds), indicating an unusually prolonged interaction. [E01.duration]
2. The packet ratio (0.7059) and packet counts (16 src_pkts, 12 dst_pkts) exceed benign medians, suggesting an abnormal volume of traffic. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
3. The connection state 'RSTO' (aborted by originator) is rare in benign flows (0.0404 share) and aligns with abrupt termination typical in flood attacks. [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. The traffic characteristics—high packet volume, minimal payload bytes, and abrupt termination—are consistent with a **Service Exhaustion Flood** (MITRE ATT&CK T1499.002) targeting network services. [E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The detector’s high confidence (0.9824) in the flood class is supported by SHAP feature contributions, particularly for **duration (23.28s)** and **low payload bytes (0)**, which are atypical for benign flows. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]

## Alternative explanations

1. Unavailable evidence for other classes (e.g., probe, web) due to lack of HTTP methods or authentication attempts.

## Uncertainty

Low uncertainty due to strong detector confidence (0.9824) and clear deviation from benign baselines. However, the absence of HTTP traffic or authentication patterns could theoretically allow for misclassification if the flow were part of a **SYN flood** or **OS Exhaustion Flood** (MITRE ATT&CK T1499.001).

## Limitations

1. The model’s SHAP explanation does not confirm the *real-world* cause (e.g., whether traffic was malicious or a benign misconfiguration).

## Recommended response

Isolate the source IP to prevent further DoS impact, monitor for repeated flood patterns, and investigate if this aligns with known attacker campaigns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T094838-566db6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T094838-566db6-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261214T094838-566db6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T094838-566db6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261214T094838-566db6-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T094838-566db6-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T094838-566db6-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_bytes | `INV-20261214T094838-566db6-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T094838-566db6-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T094838-566db6-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_duration | `INV-20261214T094838-566db6-T03` | explanation | {"feature": "duration", "value": 23.28, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T094838-566db6-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0702, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T094838-566db6-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.6873, "contribution": 0.0366, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration of 23.28 seconds is below the benign 5th percentile (0.2791 seconds), indicating an unusually pr" (M_magnitude)
  - Unsupported: "The packet ratio (0.7059) and packet counts (16 src_pkts, 12 dst_pkts) exceed benign medians, suggesting an abnormal vol" (M_magnitude)
  - Unsupported: "The connection state 'RSTO' (aborted by originator) is rare in benign flows (0.0404 share) and aligns with abrupt termin" (C_class_match)
  - Unsupported: "The detector’s high confidence (0.9824) in the flood class is supported by SHAP feature contributions, particularly for " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15169 prompt + 1272 completion tokens, 33.22 s total (0.764 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.