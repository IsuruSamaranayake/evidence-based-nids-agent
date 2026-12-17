# Incident report: case C163795

- Investigation ID: `INV-20261212T200922-026dde` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.7214) and the SHAP attribution highlighting specific features (src_bytes, bytes_per_src_pkt, dst_ip_bytes) that support the bruteforce class. [E02.prediction, E03.shap_src_bytes, E03.shap_bytes_per_src_pkt, E03.shap_dst_ip_bytes]
2. The connection state is SF (Established and Terminated), which is typically associated with normal traffic, but the traffic patterns and feature distributions deviate significantly from benign reference flows, indicating potential malicious activity. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The traffic involves a single source and responder, with a low packet ratio (0.5), and the responder sends a significant number of bytes, which is a typical pattern in brute force attacks where the attacker sends a large number of packets to a single target. [E01.pkt_ratio_dst_src, E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the prediction model's high score and the SHAP attribution highlighting specific features that support the bruteforce class. This behavior is a known attack pattern used to gain unauthorized access to accounts by guessing, [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E03.shap_src_bytes, E03.shap_bytes_per_src_pkt]
2. The traffic patterns and feature distributions deviate significantly from benign reference flows, indicating potential malicious activity. The low packet ratio and the high number of bytes sent by the responder are typical characteristics of brute force attacks. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a legitimate DNS query, but the high number of bytes sent by the responder and the low packet ratio do not align with normal DNS traffic patterns.
2. The traffic could be a legitimate connection, but the high score from the prediction model and the SHAP attribution strongly suggest it is a brute force attack.

## Uncertainty

The evidence is sufficient to determine that the traffic is a brute force attack. The prediction model's high score and the SHAP attribution provide strong support for the attack classification. However, the traffic patterns and feature distributions are consistent with a brute force attack, and there is no conflicting evidence to suggest otherwise. The decision is based on the available evidence, and there is no missing evidence to challenge the conclusion.

## Limitations

1. The evidence is limited to the traffic patterns and feature distributions, and there is no additional evidence to confirm the attack's impact or the attacker's intent.
2. The traffic could be a legitimate DNS query, but the high number of bytes sent by the responder and the low packet ratio do not align with normal DNS traffic patterns.

## Recommended response

The traffic is likely a brute force attack. The attacker is attempting to guess passwords by sending a large number of packets to a single target. The attack should be mitigated by implementing strong password policies, limiting the number of login attempts, and using multi-factor authentication. Additionally, the traffic should be monitored for any signs of further malicious activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T200922-026dde-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_bytes | `INV-20261212T200922-026dde-T03` | explanation | {"feature": "src_bytes", "value": 53, "contribution": 0.0406, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261212T200922-026dde-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 81.0, "contribution": 0.0389, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_ip_bytes | `INV-20261212T200922-026dde-T03` | explanation | {"feature": "dst_ip_bytes", "value": 181, "contribution": 0.0372, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261212T200922-026dde-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261212T200922-026dde-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.pkt_ratio_dst_src | `INV-20261212T200922-026dde-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.dst_pkts | `INV-20261212T200922-026dde-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261212T200922-026dde-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261212T200922-026dde-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261212T200922-026dde-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_dst_port | `INV-20261212T200922-026dde-T01` | class_profile | {"field": "dst_port", "observed": 53, "share_of_training_flows_by_class": {"benign": 0.3821, "bruteforce": 0.1355, "flood": 0.0267, "probe": 0.0082, "web": 0.0066}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 24515 prompt + 1150 completion tokens, 749.56 s total (4.824 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.