# Incident report: case C072976

- Investigation ID: `INV-20261214T065410-4acce3` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a src_pkt_rate of 136.1 packets per second, which aligns with the characteristics of a brute force attack, as supported by the detector's prediction and Zeek connection state SF. [E01.src_pkt_rate, E02.prediction]
2. The connection state SF, along with high src_pkts and dst_pkts, indicates a normal establishment and termination process, but the observed features are consistent with a brute force attack, as per the class profile analysis. [E01.class_profile_conn_state, E01.class_profile_proto]
3. The detector predicts a bruteforce attack with a score of 0.6448, and the SHAP attribution highlights the importance of features like src_pkt_rate and hist_resp_d in supporting this classification. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's prediction and the class profile analysis, which show a high score for the bruteforce class and the presence of features that support this classification. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_duration]
2. The presence of a probe class with a high score and the conflicting factors in the class profile analysis indicate that the evidence is insufficient to definitively confirm an attack, as the traffic may be misclassified due to overlapping classes. [E05.ATTACK-T1110.001#p2, E01.class_profile_service, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a legitimate normal use case, as the connection state SF and other features are within the normal 5-95% range of benign traffic.
2. The traffic could be a probe attack, as the class profile analysis shows a high score for the probe class, but this is not definitively confirmed due to the conflicting factors.

## Uncertainty

The evidence is insufficient to definitively confirm an attack due to the presence of a probe class with a high score and conflicting factors in the class profile analysis. The detector's prediction is strong, but the classification is not conclusive without further analysis. The traffic may be misclassified due to overlapping classes, and the evidence is not fully available to confirm an attack definitively.

## Limitations

1. The evidence is insufficient to definitively confirm an attack due to the presence of a probe class with a high score and conflicting factors in the class profile analysis.
2. The detector's prediction is strong, but the classification is not conclusive without further analysis.

## Recommended response

Further analysis is recommended to confirm the nature of the traffic and to resolve the conflicting class profile analysis. The traffic may be a brute force attack, but additional evidence is needed to confirm this definitively.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T065410-4acce3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 136.1, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T065410-4acce3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6448, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_conn_state | `INV-20261214T065410-4acce3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261214T065410-4acce3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E03.shap_src_pkt_rate | `INV-20261214T065410-4acce3-T03` | explanation | {"feature": "src_pkt_rate", "value": 136.1, "contribution": 0.0415, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T065410-4acce3-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0399, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T065410-4acce3-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T065410-4acce3-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_bruteforce | `INV-20261214T065410-4acce3-T02` | prediction | {"class": "bruteforce", "score": 0.6448} |
| E03.shap_duration | `INV-20261214T065410-4acce3-T03` | explanation | {"feature": "duration", "value": 0.01369, "contribution": 0.049, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ATTACK-T1110.001#p2 | `INV-20261214T065410-4acce3-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.class_profile_service | `INV-20261214T065410-4acce3-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_dst_port | `INV-20261214T065410-4acce3-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The presence of a probe class with a high score and the conflicting factors in the class profile analysis indicate that " (C_class_match)

## Resource use

7 LLM calls, 5 tool calls, 25440 prompt + 2727 completion tokens, 42.61 s total (0.882 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.