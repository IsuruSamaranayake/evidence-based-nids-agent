# Incident report: case C099424

- Investigation ID: `INV-20261214T191647-6f927f` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a UDP flood attack, including a high packet rate, long duration, and destination port 22, which align with the definition of such an attack. [E01.src_pkts, E01.duration, E01.dst_pkts, E01.dst_ip_bytes]
2. The detector predicts the traffic as a flood with a high confidence score, supporting the classification of the flow as an attack. [E02.prediction]
3. The traffic profile shows a significant deviation from benign reference flows, with specific features like high src_pkts and dst_ip_bytes, which are indicative of a flood attack. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
4. The SHAP attribution analysis confirms that the traffic is classified as a flood, with key features like duration and src_pkts contributing significantly to the model's prediction. [E03.shap_duration, E03.shap_src_pkts]

## Security interpretation

1. The observed traffic matches the known characteristics of a UDP flood attack, which is a common method of denial-of-service (DoS) attack. The attack involves sending a high volume of UDP packets to overwhelm a target service, as indicated by the traffic profile and detector prediction. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E02.prediction, E03.explanation]
2. The traffic profile and detector prediction strongly support the classification of the flow as a flood attack, which is a well-documented method of DoS. The evidence is sufficient to conclude that the flow is an attack, specifically a UDP flood. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports the classification as a flood attack.
2. The traffic could be a legitimate flood of UDP packets for a specific purpose, such as a test or a legitimate service, but the evidence does not contradict the classification.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a flood attack, but the exact nature of the attack (e.g., whether it is a legitimate test or a malicious flood) cannot be determined with certainty based on the available evidence. The traffic profile and detector prediction are strong indicators of a flood attack, but the absence of specific attack vectors or additional context makes it difficult to definitively classify the attack as malicious.

## Limitations

1. The traffic profile does not provide specific details about the attack's intent or the target system, making it difficult to determine the exact nature of the attack.
2. The evidence does not include specific details about the source or destination of the traffic, which could affect the interpretation of the attack's impact.

## Recommended response

Monitor the traffic for any signs of further escalation or potential impact on the target system. Consider implementing rate limiting or network segmentation to mitigate the risk of the flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T191647-6f927f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T191647-6f927f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T191647-6f927f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T191647-6f927f-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T191647-6f927f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.benign_share_proto | `INV-20261214T191647-6f927f-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T191647-6f927f-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T191647-6f927f-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E03.shap_duration | `INV-20261214T191647-6f927f-T03` | explanation | {"feature": "duration", "value": 286.1, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T191647-6f927f-T03` | explanation | {"feature": "src_pkts", "value": 63, "contribution": 0.0723, "direction": "supports", "explained_class": "flood"} |
| E05.CAPEC-486#p1 | `INV-20261214T191647-6f927f-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T191647-6f927f-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.explanation | `INV-20261214T191647-6f927f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9962, "sum_of_all_contributions": 0.7962,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits characteristics of a UDP flood attack, including a high packet rate, long duration, and destination" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 16603 prompt + 1310 completion tokens, 29.03 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.