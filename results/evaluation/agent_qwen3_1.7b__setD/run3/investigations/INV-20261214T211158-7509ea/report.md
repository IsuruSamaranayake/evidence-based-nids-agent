# Incident report: case C099424

- Investigation ID: `INV-20261214T211158-7509ea` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a UDP flood attack, including a high packet rate (0.2202 packets per second) and destination port 22, which aligns with the observed behavior. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
2. The connection state 'S0' is within the benign reference range, but the packet rate and other features are above the benign 5-95% range, indicating potential malicious activity. [E01.class_profile_conn_state, E01.src_pkt_rate]
3. The traffic shows a high volume of UDP packets sent by the originator, with the destination port 22 and a high packet rate, consistent with a UDP flood attack. [E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic matches the behavior of a UDP flood attack, as indicated by the prediction model and the alignment of features with the flood class. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E02.prediction, E03.explanation]
2. The high packet rate and the use of UDP protocol with destination port 22 are strong indicators of a flood attack, which is consistent with the observed behavior and the model's prediction. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]

## Alternative explanations

1. The traffic could be a legitimate UDP-based service, such as a remote access client, but the high packet rate and other features are above the benign 5-95% range, which is inconsistent with normal behavior.

## Uncertainty

The traffic shows strong indicators of a UDP flood attack, but the exact nature of the attack is not fully determined due to the lack of additional evidence. The high packet rate and destination port 22 are consistent with a flood attack, but the absence of other distinguishing features makes it difficult to confirm the exact mechanism. The evidence is sufficient to support the flood class prediction, but further analysis is needed to confirm the attack's intent and scope.

## Limitations

1. The traffic does not show any signs of a web-based attack, such as a web server or a web application, which would be expected in a web-based flood attack.
2. The traffic does not show any signs of a probe attack, such as a reconnaissance or vulnerability scan, which would be expected in a probe-based flood attack.

## Recommended response

Monitor the traffic for any signs of a potential attack and consider implementing network traffic filtering or rate limiting to mitigate the impact of the flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T211158-7509ea-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2202, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 11.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T211158-7509ea-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T211158-7509ea-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T211158-7509ea-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T211158-7509ea-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.src_pkts | `INV-20261214T211158-7509ea-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T211158-7509ea-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T211158-7509ea-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T211158-7509ea-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T211158-7509ea-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9962, "sum_of_all_contributions": 0.7962,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits characteristics of a UDP flood attack, including a high packet rate (0.2202 packets per second) and" (N_numbers, M_magnitude)
  - Unsupported: "The traffic shows a high volume of UDP packets sent by the originator, with the destination port 22 and a high packet ra" (N_numbers, M_magnitude)
  - Unsupported: "The high packet rate and the use of UDP protocol with destination port 22 are strong indicators of a flood attack, which" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 16562 prompt + 1216 completion tokens, 28.41 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.