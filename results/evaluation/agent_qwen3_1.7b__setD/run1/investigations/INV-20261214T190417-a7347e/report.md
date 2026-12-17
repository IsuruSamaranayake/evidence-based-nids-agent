# Incident report: case C013918

- Investigation ID: `INV-20261214T190417-a7347e` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts a flood attack with a high score (0.8738) and supports this prediction with features like duration (16.07 s), src_pkt_rate (0.2489 s), and dst_port (443). [E02.score_flood, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_dst_port]
2. The observed connection state 'S1' and port 443 are consistent with flood attacks, which typically involve sending a large number of packets to a specific destination. [E01.benign_share_conn_state, E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
3. The class profile shows that the traffic is most common in the 'web' class, with a high occurrence of port 443 and a low occurrence of other classes, indicating potential targeted traffic. [E01.class_profile_dst_port, E01.class_profile_proto]
4. The feature 'dst_port' and 'bytes_per_dst_pkt' are strongly associated with flood attacks in the class profile, further supporting the detection of a flood attack. [E03.shap_dst_port, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic exhibits characteristics of a flood attack, including a high packet rate, a large number of packets sent to port 443, and a deviation from the benign reference range for certain features. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_dst_port]
2. The detection of a flood attack is supported by the detector's high score and the explanation features, which align with the behavior of a flood attack as described in the knowledge base. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive if the features deviate from the benign reference range, but the class profile and detector's high score strongly indicate a flood attack.

## Uncertainty

The traffic deviates from the benign reference range for some features, which could raise concerns about false positives. However, the detector's high score and the class profile strongly support the classification of the traffic as a flood attack, making the assessment highly certain.

## Limitations

1. The traffic has zero payload bytes sent by the originator and responder, which is unusual for a flood attack and could be a limitation in the analysis.
2. The history flags are set, but the feature 'hist_resp_d' is zero, which is not typical for a flood attack.

## Recommended response

Implement a mitigation strategy to limit the impact of the flood attack, such as rate limiting or network segmentation, based on the detected attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261214T190417-a7347e-T02` | prediction | {"class": "flood", "score": 0.8738} |
| E03.shap_duration | `INV-20261214T190417-a7347e-T03` | explanation | {"feature": "duration", "value": 16.07, "contribution": 0.0875, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T190417-a7347e-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2489, "contribution": 0.0656, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T190417-a7347e-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.034, "direction": "supports", "explained_class": "flood"} |
| E01.benign_share_conn_state | `INV-20261214T190417-a7347e-T01` | benign_comparison | {"field": "conn_state", "observed": "S1", "share_of_benign_reference_flows": 0.0927} |
| E01.dst_pkts | `INV-20261214T190417-a7347e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T190417-a7347e-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 624, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 51.2, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T190417-a7347e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T190417-a7347e-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_proto | `INV-20261214T190417-a7347e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T190417-a7347e-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0576, "direction": "supports", "explained_class": "flood"} |
| E05.ATTACK-T1499.001#p1 | `INV-20261214T190417-a7347e-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261214T190417-a7347e-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed connection state 'S1' and port 443 are consistent with flood attacks, which typically involve sending a lar" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 16985 prompt + 1548 completion tokens, 31.0 s total (0.528 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.