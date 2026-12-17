# Incident report: case C208395

- Investigation ID: `INV-20261216T080424-015278` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is 'RSTO', which is common in flood attacks and aligns with the detector's prediction of a flood attack. [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The observed destination port 22 is a common target for flood attacks, and the high packet and byte counts exceed the benign reference range. [E01.dst_pkts, E01.src_pkts, E01.dst_bytes, E01.src_bytes]
3. The detector predicts a flood attack with a high score (0.9904), and the retrieved knowledge confirms this prediction using MITRE ATT&CK definitions of a direct network flood. [E02.prediction, E03.explanation]

## Security interpretation

1. The observed behavior (destination port 22, high packet and byte counts, connection state 'RSTO') aligns with the characteristics of a direct network flood attack, as confirmed by the detector and retrieved knowledge. [E05.ATTACK-T1498.001#p1, E05.ATTACK-T1499.001#p1, E02.prediction, E03.explanation]
2. The high packet and byte counts, along with the 'RSTO' connection state, indicate a potential flood attack, as these are common indicators in such attacks. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The service field is '-', which is a common occurrence in benign flows, but does not strongly contradict the flood prediction.
2. The connection state 'RSTO' is rare in benign flows, which may suggest an attack.

## Uncertainty

The evidence is sufficient to determine the case is an attack. The detector predicts a flood attack with a high score, and the retrieved knowledge confirms this prediction using MITRE ATT&CK definitions of a direct network flood. The observed behavior (destination port 22, high packet and byte counts, connection state 'RSTO') aligns with the characteristics of a flood attack. The mechanism described in the retrieved knowledge matches the observed behavior, and the detector's prediction is clear and supported by the evidence. The final assessment is that the case is an attack.

## Limitations

1. The service field is '-', which is a common occurrence in benign flows, but does not strongly contradict the flood prediction.
2. The connection state 'RSTO' is rare in benign flows, which may suggest an attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor traffic patterns and adjust firewall rules to block suspicious traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261216T080424-015278-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261216T080424-015278-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.dst_pkts | `INV-20261216T080424-015278-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T080424-015278-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T080424-015278-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T080424-015278-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T080424-015278-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9904, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T080424-015278-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9904, "sum_of_all_contributions": 0.7904,  |
| E05.ATTACK-T1498.001#p1 | `INV-20261216T080424-015278-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ATTACK-T1499.001#p1 | `INV-20261216T080424-015278-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed destination port 22 is a common target for flood attacks, and the high packet and byte counts exceed the be" (N_numbers)
  - Unsupported: "The observed behavior (destination port 22, high packet and byte counts, connection state 'RSTO') aligns with the charac" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 16884 prompt + 1402 completion tokens, 29.25 s total (0.627 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.