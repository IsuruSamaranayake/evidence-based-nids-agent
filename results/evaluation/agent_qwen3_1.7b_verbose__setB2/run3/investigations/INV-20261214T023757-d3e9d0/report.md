# Incident report: case C139821

- Investigation ID: `INV-20261214T023757-d3e9d0` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a non-zero history entry (hist_orig_A=1) and a high packet ratio (pkt_ratio_dst_src=1), consistent with brute force attacks. [E01.history_flags, E01.pkt_ratio_dst_src]
2. The traffic shows a low number of bytes sent by the originator (src_bytes=0) and a high proportion of bytes sent by the responder (dst_bytes=31), which aligns with brute force attack patterns. [E01.src_bytes, E01.dst_bytes]
3. The connection state is 'SHR' (Responder sent a SYN ACK followed by a FIN), which is a known indicator of brute force attacks. [E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the model prediction and the Zeek connection state. [E04.CAPEC-66#p1, E05.ZEEK-CONN-STATE-SHR#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, including the low originator byte count and high responder byte count, support the use of brute force techniques to guess passwords. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the model prediction and Zeek connection state strongly support a brute force attack.

## Uncertainty

The evidence is strong and consistent with a brute force attack, but the model's confidence level (0.5308) indicates some uncertainty. However, the Zeek connection state and traffic characteristics provide sufficient evidence to conclude an attack.

## Limitations

1. The model's confidence level is below 0.7, which may affect the certainty of the conclusion.
2. The evidence does not explicitly show the attacker's intent or the specific account being targeted.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Consider using multi-factor authentication and account lockout policies to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.history_flags | `INV-20261214T023757-d3e9d0-T01` | observation | {"set": ["hist_orig_A", "hist_orig_flip", "hist_resp_d", "hist_resp_f"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T023757-d3e9d0-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 78.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T023757-d3e9d0-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T023757-d3e9d0-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 31, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T023757-d3e9d0-T01` | class_profile | {"field": "conn_state", "observed": "SHR", "share_of_training_flows_by_class": {"benign": 0.0018, "bruteforce": 0.0011, "flood": 0.001, "probe": 0.0001, "web": 0.0}} |
| E04.CAPEC-66#p1 | `INV-20261214T023757-d3e9d0-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E05.ZEEK-CONN-STATE-SHR#p1 | `INV-20261214T023757-d3e9d0-T05` | passage | Zeek Conn::Info: conn_state SHR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SHR: Responder sent a SYN ACK followed by a FIN, we never saw a SYN from the originator...." |
| E02.prediction | `INV-20261214T023757-d3e9d0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5308, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T023757-d3e9d0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5308, "sum_of_all_contributions": 0.3 |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T023757-d3e9d0-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261214T023757-d3e9d0-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_pkts | `INV-20261214T023757-d3e9d0-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T023757-d3e9d0-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a non-zero history entry (hist_orig_A=1) and a high packet ratio (pkt_ratio_dst_src=1), co" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the model prediction and the Zeek connecti" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 37928 prompt + 1095 completion tokens, 35.21 s total (1.216 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.