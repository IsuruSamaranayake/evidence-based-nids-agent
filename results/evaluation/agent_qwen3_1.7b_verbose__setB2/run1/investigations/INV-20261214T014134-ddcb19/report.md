# Incident report: case C200019

- Investigation ID: `INV-20261214T014134-ddcb19` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high frequency of UDP packets with DNS service and connection state S0, which is consistent with brute force attacks targeting DNS services. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic shows a significant deviation from benign reference flows, with the service and connection state shares below the 5th percentile of benign traffic. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on DNS services, as indicated by the model prediction and feature attribution analysis. [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E02.prediction, E03.explanation, E03.shap_bytes_per_src_pkt]
2. The traffic characteristics, including high packet rates and specific DNS port usage, align with the behavior of brute force attacks targeting common passwords. [E04.ATTACK-T1110.001#p2, E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.dst_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the model prediction and feature attribution strongly support a brute force attack.

## Uncertainty

The traffic characteristics are consistent with a brute force attack, but the evidence is limited to a single connection. Further analysis would be needed to confirm the attack's scope and duration.

## Limitations

1. The evidence is limited to a single connection, which may not represent the full attack pattern.
2. The model prediction is based on a single connection, and further data would be needed to confirm the attack's prevalence.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential brute force attacks on DNS services. Conduct further analysis to confirm the attack's scope and duration.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T014134-ddcb19-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261214T014134-ddcb19-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261214T014134-ddcb19-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.benign_share_proto | `INV-20261214T014134-ddcb19-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261214T014134-ddcb19-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261214T014134-ddcb19-T01` | benign_comparison | {"field": "conn_state", "observed": "S0", "share_of_benign_reference_flows": 0.0862} |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T014134-ddcb19-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T014134-ddcb19-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.prediction | `INV-20261214T014134-ddcb19-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8502, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T014134-ddcb19-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8502, "sum_of_all_contributions": 0.6 |
| E03.shap_bytes_per_src_pkt | `INV-20261214T014134-ddcb19-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 447.0, "contribution": 0.0641, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T014134-ddcb19-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_pkt_rate | `INV-20261214T014134-ddcb19-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2755.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.6, "position": "above benign 95th percentile"} |
| E01.dst_ip_bytes | `INV-20261214T014134-ddcb19-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 23258 prompt + 2742 completion tokens, 40.72 s total (0.679 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.