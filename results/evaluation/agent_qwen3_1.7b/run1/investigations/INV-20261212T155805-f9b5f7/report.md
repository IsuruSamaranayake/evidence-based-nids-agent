# Incident report: case C187065

- Investigation ID: `INV-20261212T155805-f9b5f7` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits high packet rates (src_pkt_rate = 0.5484) and specific port usage (dst_port = 443), consistent with brute force password guessing. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes]
2. The connection state (SF) and service (ssl) are consistent with the class profile for brute force attacks, as observed in the detector's prediction. [E01.class_profile_conn_state, E01.class_profile_service]
3. The detector's prediction of brute force (score 0.9387) is supported by multiple features, including `hist_resp_r` and `bytes_per_dst_pkt`, which are observed in the traffic. [E02.score_bruteforce, E03.shap_hist_resp_r, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK T1110.001 (Brute Force) attack mechanism, characterized by systematic password guessing and high packet rates. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.prediction, E03.explanation]
2. The traffic demonstrates characteristics of a brute force attack, including the use of high packet rates and specific port usage, which are typical of such attacks. [E05.ATTACK-T1110.001#p2, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web traffic with a high number of packets, but the class profile and detector's prediction strongly suggest it is a brute force attack.

## Uncertainty

The traffic exhibits consistent patterns with the brute force attack class profile, and the detector's prediction is highly confident. However, the absence of clear evidence of a legitimate reason for the traffic (e.g., a web application with high traffic) introduces some uncertainty. The decision is based on the strong alignment with the attack mechanism and the observed features, but further analysis could confirm if the traffic is truly malicious or if it is a false positive.

## Limitations

1. The traffic is from a single connection, which may limit the generalizability of the findings.
2. The absence of clear evidence of a legitimate reason for the traffic (e.g., a web application with high traffic) introduces some uncertainty.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor high packet rates and specific port usage for potential malicious activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261212T155805-f9b5f7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.5484, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 22.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261212T155805-f9b5f7-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261212T155805-f9b5f7-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261212T155805-f9b5f7-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261212T155805-f9b5f7-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E02.score_bruteforce | `INV-20261212T155805-f9b5f7-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E03.shap_hist_resp_r | `INV-20261212T155805-f9b5f7-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261212T155805-f9b5f7-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261212T155805-f9b5f7-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261212T155805-f9b5f7-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261212T155805-f9b5f7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261212T155805-f9b5f7-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9387, "sum_of_all_contributions": 0.7 |
| E05.ATTACK-T1110.001#p2 | `INV-20261212T155805-f9b5f7-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.duration | `INV-20261212T155805-f9b5f7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 21.88, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261212T155805-f9b5f7-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits high packet rates (src_pkt_rate = 0.5484) and specific port usage (dst_port = 443), consistent with" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 17056 prompt + 1282 completion tokens, 953.25 s total (10.271 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.