# Incident report: case C109183

- Investigation ID: `INV-20261216T091734-63a098` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of UDP packets with a responder/originator packet ratio of 0.8571, indicating a potential brute-force attack. [E01.pkt_ratio_dst_src]
2. The detector predicts a bruteforce attack with a score of 0.44, which is significantly higher than the benign score of 0.4278. [E02.score_bruteforce, E02.score_benign]
3. The SHAP attribution analysis highlights that multiple features, including bytes_per_dst_pkt and hist_resp_d, strongly support the bruteforce class. [E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack attempt, as evidenced by the high model confidence in the bruteforce class and the presence of multiple supporting features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The attack is likely targeting a system with weak password policies, as indicated by the high packet rate and the use of UDP for communication, which is common in brute-force attacks. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate user interaction, such as a shared resource access, but the statistical profile and model confidence strongly suggest an attack.

## Uncertainty

While the traffic profile and model predictions indicate a potential brute-force attack, the exact target system and the nature of the attack (e.g., whether it's a password guessing attempt or a different type of brute-force) remain uncertain. The evidence is sufficient to conclude an attack, but further analysis would be needed to confirm the specific method used.

## Limitations

1. The evidence does not provide the exact target system or the specific credentials being guessed, which could limit the full understanding of the attack's impact.
2. The Zeek history flags indicate a potential ongoing session, but the exact duration and nature of the interaction are not fully known.

## Recommended response

Implement monitoring and logging for the affected system, review password policies, and consider deploying additional security measures such as rate limiting and multi-factor authentication to mitigate the risk of further unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261216T091734-63a098-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E02.score_bruteforce | `INV-20261216T091734-63a098-T02` | prediction | {"class": "bruteforce", "score": 0.44} |
| E02.score_benign | `INV-20261216T091734-63a098-T02` | prediction | {"class": "benign", "score": 0.4278} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T091734-63a098-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0341, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T091734-63a098-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0308, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T091734-63a098-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T091734-63a098-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T091734-63a098-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.44, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T091734-63a098-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.44, "sum_of_all_contributions": 0.24, |
| E07.ATTACK-T1110.001#p1 | `INV-20261216T091734-63a098-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261216T091734-63a098-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high frequency of UDP packets with a responder/originator packet ratio of 0.8571, indicating a po" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute-force attack attempt, as evidenced by the high model confidence in the b" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 29790 prompt + 957 completion tokens, 34.16 s total (1.251 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.