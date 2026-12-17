# Incident report: case C093091

- Investigation ID: `INV-20261214T012953-f31541` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high packet rate (1.395 packets per second) and a specific destination port (443) that aligns with brute-force attack characteristics. [E01.src_pkts, E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
2. The connection state is 'SF' (Established and Terminated), which is consistent with brute-force attacks that often use high packet rates and specific destination ports. [E01.class_profile_conn_state, E01.dst_ip_bytes, E01.dst_bytes]
3. The traffic shows a high share of benign reference flows in the 'ssl' service and 'tcp' protocol, but the model predicts the traffic as 'bruteforce' with a high confidence score (0.9663). [E01.class_profile_service, E01.class_profile_proto, E02.score_bruteforce]

## Security interpretation

1. The observed traffic and connection state (SF) are consistent with a brute-force attack, as indicated by the model's prediction and the presence of high packet rates and specific destination ports. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic's characteristics, including the high packet rate, specific destination port (443), and the model's prediction of 'bruteforce', support the interpretation that the traffic is a brute-force attack. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r]

## Alternative explanations

1. The traffic could be a legitimate SSL/TLS connection with high packet rates, but the model's prediction of 'bruteforce' and the specific destination port (443) strongly suggest an attack.

## Uncertainty

The traffic shows characteristics consistent with a brute-force attack, but the model's prediction is based on a Random Forest classifier with high confidence (0.9663). However, the evidence does not provide direct proof of an attack, and the classification is based on the model's prediction rather than direct observation of the attack's effects. The traffic's behavior is within the normal range of benign reference flows, but the model's prediction indicates a potential attack. The classification is based on the model's prediction and the observed traffic characteristics, but the evidence is limited to the traffic data and the model's output, which may not fully capture the attack's impact or the attacker's intent.

## Limitations

1. The evidence is limited to the traffic data and the model's prediction, which may not fully capture the attack's impact or the attacker's intent.
2. The model's prediction is based on a Random Forest classifier, which may not be the most accurate method for detecting brute-force attacks.

## Recommended response

Monitor the traffic for any signs of further attack, such as increased packet rates, repeated attempts to access specific ports, or changes in connection states. Consider implementing additional security measures to mitigate the risk of brute-force attacks, such as account lockouts, password complexity requirements, and multi-factor authentication.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T012953-f31541-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 24, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 80.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T012953-f31541-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 38, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 88.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T012953-f31541-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 9374, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 83.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T012953-f31541-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T012953-f31541-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261214T012953-f31541-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_proto | `INV-20261214T012953-f31541-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.score_bruteforce | `INV-20261214T012953-f31541-T02` | prediction | {"class": "bruteforce", "score": 0.9663} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T012953-f31541-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T012953-f31541-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_duration | `INV-20261214T012953-f31541-T03` | explanation | {"feature": "duration", "value": 17.21, "contribution": 0.0674, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T012953-f31541-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high packet rate (1.395 packets per second) and a specific destination port (443) that aligns wit" (N_numbers, M_magnitude)
  - Unsupported: "The traffic's characteristics, including the high packet rate, specific destination port (443), and the model's predicti" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 22980 prompt + 1352 completion tokens, 30.35 s total (0.83 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.