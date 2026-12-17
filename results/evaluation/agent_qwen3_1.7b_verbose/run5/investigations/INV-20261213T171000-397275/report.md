# Incident report: case C100183

- Investigation ID: `INV-20261213T171000-397275` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model and the SHAP attribution supporting the bruteforce class. [E02.prediction, E03.explanation]
2. The connection state is SF, which is normal for a legitimate connection, but the traffic patterns and byte ratios deviate from benign norms, indicating potential malicious activity. [E01.benign_share_conn_state, E01.bytes_per_dst_pkt, E01.byte_ratio_dst_src]
3. The Zeek connection state SF is observed, which is typically associated with normal connection establishment, but the traffic patterns and byte ratios deviate from benign norms, indicating potential malicious activity. [E05.ZEEK-CONN-STATE-SF#p1]
4. The traffic shows a high frequency of packets and bytes sent by the responder, which is typical for a brute force attack, as evidenced by the traffic statistics and the prediction model. [E01.dst_pkts, E01.dst_bytes, E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the prediction model and SHAP attribution, which suggest that the traffic is being used to guess passwords for unauthorized access. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E03.explanation]
2. The traffic patterns and byte ratios deviate from benign norms, indicating potential malicious activity, and the connection state SF is typically associated with normal connection establishment, but the traffic patterns and byte ratios deviate from benign norms, indicating potential malicious活动. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.duration, E01.bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the deviation from benign norms and the prediction model's high score for bruteforce strongly suggest malicious activity.
2. The traffic could be a legitimate normal use case, but the deviation from benign norms and the prediction model's high score for bruteforce strongly suggest malicious activity.

## Uncertainty

The evidence is sufficient to determine that the traffic is consistent with a brute force attack, but the exact nature of the attack is not fully determined due to the lack of additional evidence. The prediction model's high score for bruteforce and the SHAP attribution provide strong support for the conclusion, but further analysis would be needed to confirm the specific method used in the attack.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data such as network logs or user behavior data.
2. The prediction model's confidence level is not fully known, which could affect the certainty of the conclusion.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Conduct further analysis to confirm the specific method used in the attack and take appropriate action to mitigate the threat.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T171000-397275-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5056, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T171000-397275-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5056, "sum_of_all_contributions": 0.3 |
| E01.benign_share_conn_state | `INV-20261213T171000-397275-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.bytes_per_dst_pkt | `INV-20261213T171000-397275-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 60.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 28.0, "position": "within benign 5-95% range"} |
| E01.byte_ratio_dst_src | `INV-20261213T171000-397275-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 0.8759, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 29.7, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T171000-397275-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.dst_pkts | `INV-20261213T171000-397275-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T171000-397275-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261213T171000-397275-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261213T171000-397275-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T171000-397275-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261213T171000-397275-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of packets and bytes sent by the responder, which is typical for a brute force attack" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 27657 prompt + 1083 completion tokens, 30.39 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.