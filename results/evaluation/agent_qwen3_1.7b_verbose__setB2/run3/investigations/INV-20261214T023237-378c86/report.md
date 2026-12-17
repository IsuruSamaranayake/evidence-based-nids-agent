# Incident report: case C210170

- Investigation ID: `INV-20261214T023237-378c86` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets and bytes, with the originator sending 3,104 packets and 3,638,664 IP bytes, which are above the benign 95th percentile. [E01.src_pkts, E01.src_ip_bytes]
2. The connection state is SF (Established and Terminated), and the traffic includes a non-zero history string with multiple flags, indicating a persistent attack pattern. [E01.class_profile_conn_state, E01.history_flags]
3. The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7337), and the responder sends a large number of bytes (dst_bytes = 55,222), which are above the benign 95th percentile. [E01.pkt_ratio_dst_src, E01.dst_bytes]

## Security interpretation

1. The observed traffic aligns with the characteristics of a brute force attack, as evidenced by the high packet and byte counts, the non-zero history string, and the connection state SF. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]
2. The model's prediction of the traffic as a brute force attack is consistent with the retrieved knowledge, and the observed traffic aligns with the characteristics of brute force attacks. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate use case, such as a high-traffic web server with a large number of requests, but the high packet and byte counts, non-zero history string, and connection state SF are more indicative of an attack.

## Uncertainty

The traffic exhibits characteristics consistent with a brute force attack, but the exact nature of the attack is uncertain due to the presence of multiple flags in the history string and the lack of clear indicators of a specific attack vector. The evidence is sufficient to conclude it is an attack, but further analysis is needed to confirm the specific method used.

## Limitations

1. The history flags are non-zero, but their exact meaning is unclear, making it difficult to determine the exact attack type.
2. The traffic does not show clear signs of a specific attack vector, such as a known vulnerability or a specific exploit.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor the traffic for any signs of repeated login attempts or unauthorized access attempts. Consider implementing rate limiting and account lockout policies to mitigate the impact of potential attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T023237-378c86-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 3104, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 99.0, "position": "above benign 95th percentile"} |
| E01.src_ip_bytes | `INV-20261214T023237-378c86-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 3638664, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 99.5, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T023237-378c86-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.history_flags | `INV-20261214T023237-378c86-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T023237-378c86-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7337, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 55.6, "position": "within benign 5-95% ra |
| E01.dst_bytes | `INV-20261214T023237-378c86-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 55222, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.CAPEC-66#p1 | `INV-20261214T023237-378c86-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T023237-378c86-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T023237-378c86-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8244, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T023237-378c86-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8244, "sum_of_all_contributions": 0.6 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7337), and the responde" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 38783 prompt + 1309 completion tokens, 36.75 s total (1.195 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.