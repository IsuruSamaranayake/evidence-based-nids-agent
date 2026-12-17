# Incident report: case C174361

- Investigation ID: `INV-20261214T231606-10fa6b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP (proto="tcp") which occurs in 0.5506 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The packet ratio (dst_pkts/src_pkts = 2.667) exceeds the 95th percentile of benign flows (2.4) (E01.pkt_ratio_dst_src). [E01.pkt_ratio_dst_src]
3. The connection duration (7.323s) falls within the benign 5-95% range (E01.duration). [E01.duration]

## Security interpretation

1. The high packet ratio (2.667) could indicate a legitimate service interaction, such as a DNS query response or a brief protocol exchange, rather than a flood attack mechanism (E01.pkt_ratio_dst_src, E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.pkt_ratio_dst_src]
2. The model’s SHAP analysis supports benign classification primarily due to low opposing contributions from flood-related features (e.g., duration and packet rate) (E03.shap_duration, E03.shap_src_pkt_rate). [E04.ATTACK-T1499.002#p1, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. The conn_state="S1" (established but not terminated) could indicate a partial or interrupted benign interaction (E05.ZEEK-CONN-STATE-S1#p1).
2. The low src_pkts (2) and src_bytes (0) align with benign HTTP requests (e.g., GET methods) (E01.src_pkts, E01.src_bytes).

## Uncertainty

Conflicting evidence exists: while the packet ratio (2.667) is above the benign 95th percentile, it is not definitive for an attack. The model’s SHAP contributions for flood are weak, but the connection state and duration do not strongly support benign classification. A human review is recommended to resolve ambiguity.

## Limitations

1. The model’s SHAP analysis does not explain the real-world cause of the traffic, only the model’s probabilistic support (E03.explanation).
2. No HTTP transaction depth or file transfer activity was recorded (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Monitor the connection for further benign activity or escalate if additional suspicious behavior (e.g., repeated high-volume traffic) is observed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T231606-10fa6b-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.pkt_ratio_dst_src | `INV-20261214T231606-10fa6b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 96.4, "position": "above benign 95th perce |
| E01.duration | `INV-20261214T231606-10fa6b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 7.323, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 68.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T231606-10fa6b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T231606-10fa6b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T231606-10fa6b-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_duration | `INV-20261214T231606-10fa6b-T03` | explanation | {"feature": "duration", "value": 7.323, "contribution": 0.0901, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261214T231606-10fa6b-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2731, "contribution": 0.0784, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 20301 prompt + 1509 completion tokens, 38.93 s total (0.857 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.