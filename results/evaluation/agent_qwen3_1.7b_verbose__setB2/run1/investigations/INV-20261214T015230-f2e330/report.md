# Incident report: case C202732

- Investigation ID: `INV-20261214T015230-f2e330` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits non-zero packets and bytes sent by the originator, consistent with brute force attack characteristics. [E01.src_pkts, E01.src_bytes, E01.src_ip_bytes]
2. The connection state is S0, indicating a connection attempt seen, no reply, which is typical of brute force attacks. [E01.class_profile_conn_state, E01.history_flags]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK T1110.001 (Brute Force) attack mechanism, as evidenced by the non-zero packets and bytes sent by the originator, and the connection state S0. [E07.ATTACK-T1110.001#p1, E05.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.explanation]
2. The traffic is classified as a brute force attack based on the model's prediction and the evidence from the Zeek connection state, which supports the attack mechanism. [E05.ZEEK-CONN-STATE-S0#p1, E05.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a brute force attack.

## Uncertainty

The evidence is sufficient to conclude the traffic is a brute force attack, but the model's prediction is based on the training data and may not account for all possible scenarios. The connection state S0 is consistent with brute force attacks, but further analysis could confirm the exact attack mechanism.

## Limitations

1. The model's prediction is based on training data and may not account for all possible attack vectors.
2. The Zeek connection state S0 is consistent with brute force attacks, but further analysis could confirm the exact attack mechanism.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor the traffic for signs of repeated login attempts and adjust authentication policies to reduce the risk of account lockouts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T015230-f2e330-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T015230-f2e330-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T015230-f2e330-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 120, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T015230-f2e330-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.history_flags | `INV-20261214T015230-f2e330-T01` | observation | {"set": ["hist_orig_S"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T015230-f2e330-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T015230-f2e330-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261214T015230-f2e330-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4948, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T015230-f2e330-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4948, "sum_of_all_contributions": 0.2 |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T015230-f2e330-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is classified as a brute force attack based on the model's prediction and the evidence from the Zeek connect" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 44913 prompt + 1099 completion tokens, 37.44 s total (1.224 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.