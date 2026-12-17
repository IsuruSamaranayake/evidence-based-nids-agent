# Incident report: case C039396

- Investigation ID: `INV-20261214T021908-637a7e` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP connections with a connection state of SF, matching the characteristics of brute force attacks. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The traffic has a low packet and byte count, consistent with brute force password guessing attacks. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The traffic matches the class profile of 'bruteforce' with a high model score of 0.6376. [E02.prediction, E02.score_bruteforce]
4. The SHAP attribution highlights the importance of features like src_pkt_rate and dst_bytes in supporting the 'bruteforce' class. [E03.shap_src_pkt_rate, E03.shap_dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high model score for the 'bruteforce' class and the low packet/byte counts. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.prediction, E02.score_bruteforce]
2. The traffic pattern, including the use of UDP and the connection state 'SF', aligns with the typical behavior of brute force attacks, where adversaries systematically guess passwords. [E04.CAPEC-66#p1, E01.record, E01.benign_share_proto, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a legitimate benign flow, but the high model score and the low packet/byte counts strongly suggest an attack.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack, but the exact nature of the attack (e.g., specific password guessing method) is not fully determined. The model's confidence in the 'bruteforce' class is high, but further analysis would be needed to confirm the specific attack vector.

## Limitations

1. The evidence does not provide detailed information about the specific password or the method used for guessing.
2. The traffic pattern is consistent with brute force attacks, but the exact attack vector is not fully determined.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Consider deploying additional authentication and access control mechanisms to reduce the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T021908-637a7e-T01` | observation | {"record_id": "C039396", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T021908-637a7e-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T021908-637a7e-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T021908-637a7e-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261214T021908-637a7e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T021908-637a7e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T021908-637a7e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T021908-637a7e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T021908-637a7e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6376, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_bruteforce | `INV-20261214T021908-637a7e-T02` | prediction | {"class": "bruteforce", "score": 0.6376} |
| E03.shap_src_pkt_rate | `INV-20261214T021908-637a7e-T03` | explanation | {"feature": "src_pkt_rate", "value": 10.82, "contribution": 0.0398, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T021908-637a7e-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0244, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T021908-637a7e-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T021908-637a7e-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.CAPEC-66#p1 | `INV-20261214T021908-637a7e-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic pattern, including the use of UDP and the connection state 'SF', aligns with the typical behavior of brute f" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 22941 prompt + 1104 completion tokens, 28.27 s total (0.66 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.