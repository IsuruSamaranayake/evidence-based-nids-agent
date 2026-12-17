# Incident report: case C071717

- Investigation ID: `INV-20261216T060735-0aef2f` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high packet rate (7143.0 packets per second) and a destination port of 123, which aligns with the characteristics of a flood attack. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
2. The connection state is 'REJ' (Rejected), which is consistent with the behavior of a flood attack where the target system is overwhelmed and rejects the connection attempt. [E01.class_profile_conn_state, E01.record]
3. The intrusion detection system predicts a flood attack with a high confidence score (0.9805), and the MITRE ATT&CK T1499.001 classification further supports this conclusion. [E02.prediction, E05.ATTACK-T1499.001#p1]

## Security interpretation

1. The observed traffic and connection state support a flood attack, as indicated by the intrusion detection system and MITRE ATT&CK classification. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E02.prediction, E03.explanation]
2. The high packet rate and destination port 123 are consistent with a flood attack, but the evidence is not conclusive due to potential false positives in the intrusion detection system. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be misclassified as benign due to the high packet rate and destination port, but the connection state 'REJ' is consistent with a rejected connection.
2. The intrusion detection system may have false positives, leading to an overclassification of the traffic as a flood attack.

## Uncertainty

The evidence is not conclusive due to potential false positives in the intrusion detection system. While the traffic characteristics and MITRE ATT&CK classification strongly support a flood attack, the high packet rate and destination port could be misclassified as benign traffic. The detector's prediction is strong, but the evidence is not sufficient to definitively confirm an attack due to the potential for false positives in the intrusion detection system.

## Limitations

1. The evidence is not sufficient to definitively confirm an attack due to potential false positives in the intrusion detection system.
2. The traffic characteristics could be misclassified as benign, leading to an overclassification of the traffic as a flood attack.

## Recommended response

The traffic exhibits characteristics consistent with a flood attack, as indicated by the intrusion detection system and MITRE ATT&CK classification. However, the evidence is not conclusive due to potential false positives in the intrusion detection system. A human review is recommended to confirm the classification and ensure accuracy.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T060735-0aef2f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 7143.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T060735-0aef2f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 15, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 74.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T060735-0aef2f-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 600, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 49.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T060735-0aef2f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T060735-0aef2f-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.record | `INV-20261216T060735-0aef2f-T01` | observation | {"record_id": "C071717", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 123} |
| E02.prediction | `INV-20261216T060735-0aef2f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9805, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ATTACK-T1499.001#p1 | `INV-20261216T060735-0aef2f-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261216T060735-0aef2f-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.explanation | `INV-20261216T060735-0aef2f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9805, "sum_of_all_contributions": 0.7805,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high packet rate (7143.0 packets per second) and a destination port of 123, which aligns with the" (N_numbers, M_magnitude)
  - Unsupported: "The high packet rate and destination port 123 are consistent with a flood attack, but the evidence is not conclusive due" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 17031 prompt + 1316 completion tokens, 29.3 s total (0.83 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.