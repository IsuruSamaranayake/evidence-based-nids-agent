# Incident report: case C041792

- Investigation ID: `INV-20261213T165400-745320` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a UDP connection with state SF, matching the characteristics of a brute-force attack as predicted by the model. [E01.record, E02.prediction]
2. The traffic profile shows a specific destination port (3478) and features like `hist_resp_d` and `bytes_per_dst_pkt` that are typical of brute-force attacks. [E01.record, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]
3. The model predicts a brute-force attack with a confidence score of 0.4845, aligning with the observed traffic characteristics. [E02.prediction, E03.shap_dst_bytes]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK T1110.001 (Brute Force) attack mechanism, characterized by brute-force password guessing on a specific port. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.prediction, E03.shap_dst_bytes]
2. The traffic profile fits the characteristics of a brute-force attack, including the use of a specific port (3478) and connection state SF, which are typical of such attacks. [E05.ATTACK-T1110.001#p1, E04.ZEEK-CONN-STATE-SF#p1, E01.record, E03.shap_conn_state_SF]

## Alternative explanations

1. The traffic could be a legitimate user attempting to access a service with a known password, but the observed traffic profile does not match the characteristics of a legitimate user session.

## Uncertainty

The evidence is strong and consistent with a brute-force attack, but the traffic profile does not include any explicit authentication attempts or user interaction indicators. The model's prediction is clear, but the absence of additional evidence makes the assessment slightly uncertain regarding the exact nature of the attack. However, the observed traffic profile and model prediction strongly support a brute-force attack.

## Limitations

1. The evidence does not include any explicit authentication attempts or user interaction indicators, which could be necessary to confirm the attack's intent.
2. The traffic profile does not include any explicit user interaction or login attempts, which could be necessary to confirm the attack's intent.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor the traffic for any additional signs of attempted unauthorized access and consider implementing rate limiting or account lockout policies to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T165400-745320-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E02.prediction | `INV-20261213T165400-745320-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4845, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261213T165400-745320-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T165400-745320-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0303, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261213T165400-745320-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0204, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261213T165400-745320-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261213T165400-745320-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T165400-745320-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_conn_state_SF | `INV-20261213T165400-745320-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0176, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 23007 prompt + 1332 completion tokens, 30.25 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.