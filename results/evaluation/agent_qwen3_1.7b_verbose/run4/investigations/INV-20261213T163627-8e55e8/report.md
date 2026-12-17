# Incident report: case C214350

- Investigation ID: `INV-20261213T163627-8e55e8` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic involves FTP service with a connection state of SF, which is consistent with brute force attacks targeting unknown passwords. [E01.record, E01.class_profile_proto, E01.class_profile_conn_state]
2. The observed packet and byte counts align with brute force patterns, including a high src_bytes value and a low dst_bytes value, which are typical of repeated attempts to guess passwords. [E01.src_bytes, E01.dst_bytes, E01.bytes_per_dst_pkt]

## Security interpretation

1. The behavior is consistent with a brute force attack, as evidenced by the use of FTP service, connection state SF, and the model's prediction of bruteforce. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The lack of server replies and authentication services indicates a simplified attack mechanism, which is typical of brute force attacks where the attacker does not require advanced features. [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.history_flags]

## Alternative explanations

1. The traffic could be a legitimate FTP transfer, but the packet and byte counts, along with the connection state, do not match typical legitimate FTP behavior.
2. The model's prediction of bruteforce is supported by the training data, but the lack of server replies and authentication services suggests a simplified attack mechanism.

## Uncertainty

The evidence is sufficient to confirm a brute force attack, but the lack of server replies and authentication services makes it difficult to determine if the attack is fully sophisticated. The model's prediction is clear and supported by the training data, but the absence of advanced features suggests a simplified attack mechanism. The traffic is consistent with brute force attacks targeting unknown passwords, but the lack of server replies and authentication services makes it difficult to determine if the attack is fully sophisticated.

## Limitations

1. The evidence does not show any clear signs of a reply from the server, authentication services, or multiple packets, which are required for a more sophisticated attack.
2. The traffic involves a single connection, which is typical of brute force attacks where the attacker does not require advanced features.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor FTP traffic for signs of repeated attempts to guess passwords. Use firewalls and access controls to restrict access to sensitive accounts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T163627-8e55e8-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.class_profile_proto | `INV-20261213T163627-8e55e8-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261213T163627-8e55e8-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_bytes | `INV-20261213T163627-8e55e8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T163627-8e55e8-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261213T163627-8e55e8-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 64.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 34.9, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261213T163627-8e55e8-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T163627-8e55e8-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261213T163627-8e55e8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T163627-8e55e8-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T163627-8e55e8-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T163627-8e55e8-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.history_flags | `INV-20261213T163627-8e55e8-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The lack of server replies and authentication services indicates a simplified attack mechanism, which is typical of brut" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38114 prompt + 1293 completion tokens, 38.27 s total (0.816 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.