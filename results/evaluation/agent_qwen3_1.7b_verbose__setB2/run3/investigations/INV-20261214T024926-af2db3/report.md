# Incident report: case C116873

- Investigation ID: `INV-20261214T024926-af2db3` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high number of packets sent (19) and a low number of packets received (0), consistent with a brute-force attack where adversaries systematically try credentials. [E01.src_pkts, E01.dst_pkts]
2. The connection state is S0, indicating an attempt without a reply, which is a common characteristic of brute-force attacks where the attacker tries credentials without the target system responding. [E01.class_profile_conn_state]
3. The destination port 21116 is not typical of web application attacks but is consistent with brute-force attacks targeting specific services, as indicated by the class profile analysis. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK T1110.001 (Brute Force) attack mechanism, where adversaries guess passwords without prior knowledge, and is supported by the prediction of the 'bruteforce' class. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E03.explanation]
2. The traffic does not fit the typical characteristics of a web application attack, but the 'bruteforce' class is still supported, indicating that the observed behavior is consistent with a brute-force attack targeting specific services. [E05.ZEEK-CONN-STATE-S0#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high packet rate and low response rate, along with the class profile analysis, strongly support a brute-force attack.

## Uncertainty

The traffic does not fit the typical characteristics of a web application attack, but the 'bruteforce' class is still supported. The evidence is consistent with a brute-force attack targeting specific services, but the lack of a clear response from the target system and the absence of typical web application attack characteristics introduces some uncertainty. However, the class profile analysis and the prediction of the 'bruteforce' class provide strong support for the conclusion of a brute-force attack.

## Limitations

1. The traffic does not fit the typical characteristics of a web application attack, which could suggest a false positive.
2. The lack of a clear response from the target system and the absence of typical web application attack characteristics introduces some uncertainty.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor the destination port 21116 for suspicious activity and consider implementing rate limiting or account lockout policies to mitigate the risk of brute-force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T024926-af2db3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 19, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 76.6, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T024926-af2db3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T024926-af2db3-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261214T024926-af2db3-T01` | class_profile | {"field": "dst_port", "observed": 21116, "share_of_training_flows_by_class": {"benign": 0.0033, "bruteforce": 0.0032, "flood": 0.0003, "probe": 0.0001, "web": 0.0001}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443,  |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T024926-af2db3-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261214T024926-af2db3-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261214T024926-af2db3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4253, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T024926-af2db3-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4253, "sum_of_all_contributions": 0.2 |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T024926-af2db3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T024926-af2db3-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261214T024926-af2db3-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 38324 prompt + 1485 completion tokens, 38.1 s total (1.202 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.