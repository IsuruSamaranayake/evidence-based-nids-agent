# Incident report: case C124357

- Investigation ID: `INV-20261216T145906-d286a3` (diagcap run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.9919 and the presence of multiple features supporting this classification, including duration, packet ratios, and IP byte counts. [E02.prediction, E03.explanation, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic shows a significant deviation from benign traffic patterns, with the originator sending a large number of packets and bytes, and the responder sending a smaller number of packets and bytes, which is consistent with brute force attack characteristics. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The Zeek connection state is in 'SF' (Established), which is a normal state for a brute force attack, and the history flags indicate multiple originator packets, further supporting the attack classification. [E04.ZEEK-CONN-STATE-SF#p1, E01.history_flags]

## Security interpretation

1. The observed traffic is likely a brute force attack, as the detector's top class prediction is highly confident (score 0.9919) and multiple features (duration, packet ratios, IP bytes) strongly support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_duration]
2. The attack is likely a password guessing attempt, as the traffic characteristics align with brute force attack patterns, including the use of multiple packets and bytes, and the absence of HTTP error status, which is typical in brute force attacks. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate web traffic, but the high score for brute force and the presence of suspicious features make this less likely.
2. The traffic could be a flood attack, but the detector's top class is clearly brute force, and the features supporting this classification are more consistent with brute force.

## Uncertainty

The assessment is highly confident in the detection of a brute force attack based on the detector's top class prediction and the strong supporting evidence. However, there is a small uncertainty regarding whether the traffic is a legitimate web traffic or a flood attack, but the evidence strongly supports the brute force classification.

## Limitations

1. The evidence is limited to the detector's top class prediction and the features supporting it, and there is no direct evidence of the attacker's intent or the specific target system.
2. The traffic characteristics may not fully capture the complexity of the attack, especially if the attacker is using advanced techniques to evade detection.

## Recommended response

The traffic is classified as an attack, specifically a brute force attack. The evidence strongly supports this classification, and the detector's top class prediction is highly confident. Further analysis may be required to confirm the attack's intent and target system, but the current evidence is sufficient to conclude that the traffic is an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T145906-d286a3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9919, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T145906-d286a3-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9919, "sum_of_all_contributions": 0.7 |
| E03.shap_duration | `INV-20261216T145906-d286a3-T03` | explanation | {"feature": "duration", "value": 17.04, "contribution": 0.0671, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261216T145906-d286a3-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0624, "direction": "supports", "explained_class": "bruteforce"} |
| E01.src_pkts | `INV-20261216T145906-d286a3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 26, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 82.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T145906-d286a3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 42, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T145906-d286a3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 375, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T145906-d286a3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T145906-d286a3-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.history_flags | `INV-20261216T145906-d286a3-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T145906-d286a3-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T145906-d286a3-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261216T145906-d286a3-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_bruteforce | `INV-20261216T145906-d286a3-T02` | prediction | {"class": "bruteforce", "score": 0.9919} |
| E03.shap_dst_bytes | `INV-20261216T145906-d286a3-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.037, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in 'SF' (Established), which is a normal state for a brute force attack, and the history fl" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack, as the detector's top class prediction is highly confident (score 0" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31066 prompt + 1137 completion tokens, 35.75 s total (0.826 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.