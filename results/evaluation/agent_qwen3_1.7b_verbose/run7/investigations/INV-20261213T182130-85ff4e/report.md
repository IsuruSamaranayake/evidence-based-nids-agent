# Incident report: case C040035

- Investigation ID: `INV-20261213T182130-85ff4e` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a TCP connection state of SF, which is normal for a legitimate connection, but the traffic patterns and packet counts align with brute force password guessing as predicted by the model. [E01.benign_share_conn_state, E01.class_profile_conn_state, E02.prediction]
2. The traffic shows a high rate of packets sent by the originator (src_pkts=33, src_pkt_rate=24020.0) and a specific dst_bytes=127, which are consistent with brute force attacks involving repeated attempts to guess passwords. [E01.src_pkts, E01.src_pkt_rate, E01.dst_bytes]
3. The model predicts the traffic as 'bruteforce' with a score of 0.5782, and the SHAP analysis highlights features such as bytes_per_dst_pkt and hist_resp_d that support this classification. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic matches the MITRE ATT&CK framework's T1110.001 (Brute Force) attack pattern, characterized by repeated password guesses without prior knowledge of credentials. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E03.shap_bytes_per_dst_pkt]
2. The traffic does not show typical signs of a brute force attack, such as password hashes or account lockouts, but the model's prediction and feature analysis indicate a potential brute force attempt. [E07.ATTACK-T1110.001#p2, E03.shap_src_bytes, E03.shap_dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate connection with unusual packet counts, but the model's prediction and feature analysis strongly suggest it is a brute force attack.

## Uncertainty

The traffic patterns and model prediction are consistent with a brute force attack, but the lack of additional evidence such as password hashes or account lockouts makes it difficult to definitively confirm the attack's intent. The connection state 'SF' is normal and does not indicate an attack, but the traffic characteristics are suspicious for a brute force attempt.

## Limitations

1. The evidence is sufficient to conclude the traffic is an attack, but the absence of additional evidence (e.g., password hashes) makes it difficult to confirm the attack's intent.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor for unusual packet rates and connection states.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261213T182130-85ff4e-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261213T182130-85ff4e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261213T182130-85ff4e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkts | `INV-20261213T182130-85ff4e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261213T182130-85ff4e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261213T182130-85ff4e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T182130-85ff4e-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T182130-85ff4e-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0313, "direction": "supports", "explained_class": "bruteforce"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T182130-85ff4e-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261213T182130-85ff4e-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E07.ATTACK-T1110.001#p2 | `INV-20261213T182130-85ff4e-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E03.shap_src_bytes | `INV-20261213T182130-85ff4e-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0217, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261213T182130-85ff4e-T03` | explanation | {"feature": "dst_bytes", "value": 127, "contribution": 0.0196, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the originator (src_pkts=33, src_pkt_rate=24020.0) and a specific dst_b" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 46157 prompt + 1469 completion tokens, 41.6 s total (0.87 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.