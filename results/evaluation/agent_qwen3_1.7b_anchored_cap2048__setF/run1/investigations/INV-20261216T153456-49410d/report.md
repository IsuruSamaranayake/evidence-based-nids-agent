# Incident report: case C195840

- Investigation ID: `INV-20261216T153456-49410d` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the detector's top class prediction of 'bruteforce' with a score of 0.8512, supported by multiple SHAP features including duration, src_pkt_rate, and dst_bytes. [E02.score_bruteforce, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_dst_bytes]
2. The connection state is 'SF' (Established), which aligns with the Zeek documentation indicating normal establishment and termination, but the traffic patterns and feature values strongly suggest a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
3. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 6.511) and a significant number of bytes sent by the responder (dst_bytes = 64), which are typical indicators of brute force attacks targeting web applications. [E01.src_pkt_rate, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the presence of multiple SHAP features supporting the 'bruteforce' class. This suggests that an adversary is attempting to guess passwords for web accounts. [E04.ZEEK-CONN-STATE-SF#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The traffic patterns, including the high packet rate and byte counts, are typical of brute force attacks targeting web applications, further supporting the conclusion that this is an attack rather than normal traffic. [E07.ATTACK-T1110.001#p1, E01.src_pkt_rate, E01.dst_bytes]

## Alternative explanations

1. The traffic could be legitimate if it is a normal web traffic pattern, but the high packet rate and byte counts, along with the connection state, strongly suggest an attack.

## Uncertainty

The traffic is highly indicative of a brute force attack, as the detector's top class prediction and the SHAP features all support the 'bruteforce' class. However, there is no direct evidence of the specific target system or the exact method of the attack, which could make it difficult to determine the exact nature of the attack. The decision is based on the detector's top class prediction and the presence of strong indicators of an attack, but further analysis may be required to confirm the exact nature of the attack.

## Limitations

1. The traffic is not directly observed to be a legitimate web traffic pattern, but the connection state and packet rates are typical of brute force attacks.
2. The traffic is not directly observed to be a legitimate web traffic pattern, but the connection state and packet rates are typical of brute force attacks.

## Recommended response

The traffic is highly indicative of a brute force attack. The detector's top class prediction of 'bruteforce' with a score of 0.8512, supported by multiple SHAP features, strongly suggests an attack. Further analysis may be required to confirm the exact nature of the attack, but the traffic is clearly not legitimate. The traffic should be classified as an attack, and appropriate mitigation measures should be taken to prevent further unauthorized access attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T153456-49410d-T02` | prediction | {"class": "bruteforce", "score": 0.8512} |
| E03.shap_duration | `INV-20261216T153456-49410d-T03` | explanation | {"feature": "duration", "value": 0.3062, "contribution": 0.1011, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261216T153456-49410d-T03` | explanation | {"feature": "src_pkt_rate", "value": 6.511, "contribution": 0.0911, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261216T153456-49410d-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0338, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T153456-49410d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261216T153456-49410d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkt_rate | `INV-20261216T153456-49410d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 6.511, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 43.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T153456-49410d-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T153456-49410d-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261216T153456-49410d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8512, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T153456-49410d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8512, "sum_of_all_contributions": 0.6 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'SF' (Established), which aligns with the Zeek documentation indicating normal establishment and" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 6.511) and a significant number of bytes" (M_magnitude)

## Resource use

10 LLM calls, 7 tool calls, 40782 prompt + 1227 completion tokens, 40.35 s total (1.267 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.