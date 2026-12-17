# Incident report: case C174760

- Investigation ID: `INV-20261214T013024-b5a050` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits characteristics consistent with a brute-force attack, including the use of TCP, SSL, and a connection state of 'SF', which is common in such attacks. [E01.class_profile_proto, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The traffic is within the benign reference range for most features, including packet ratios, byte ratios, and connection states, making it difficult to distinguish from benign traffic. [E01.bytes_per_dst_pkt, E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src, E01.duration]
3. The SHAP model attribution supports the classification as a brute-force attack, but the evidence is insufficient to definitively determine if the traffic is an attack. [E03.shap_duration, E03.shap_hist_resp_r, E03.shap_hist_resp_d, E03.shap_pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic matches the characteristics of a brute-force attack, which involves systematically guessing passwords. However, the evidence is insufficient to confirm the presence of an actual attack due to the close similarity to benign traffic. [E07.ATTACK-T1110#p1, E07.ATTACK-T1110.001#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be benign, as it falls within the reference range for most features.
2. The connection state 'SF' is common in benign traffic, making it difficult to distinguish from normal activity.

## Uncertainty

The evidence is insufficient to definitively classify the traffic as an attack. While the SHAP model supports a brute-force attack, the close similarity to benign traffic and the lack of clear deviations in most features make it impossible to determine with certainty. The connection state 'SF' is common in benign traffic, further complicating the classification.

## Limitations

1. The traffic is within the benign reference range for most features, making it difficult to distinguish from benign traffic.
2. The evidence does not clearly differentiate this case from benign traffic.

## Recommended response

Further analysis is required to determine if the traffic is an actual attack or if it is benign. The evidence is insufficient to definitively classify the traffic as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T013024-b5a050-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T013024-b5a050-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T013024-b5a050-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.bytes_per_dst_pkt | `INV-20261214T013024-b5a050-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 227.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 66.1, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T013024-b5a050-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.68, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% rang |
| E01.byte_ratio_dst_src | `INV-20261214T013024-b5a050-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 5.414, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 86.2, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T013024-b5a050-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.76, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.1, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261214T013024-b5a050-T03` | explanation | {"feature": "duration", "value": 16.76, "contribution": 0.0632, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T013024-b5a050-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0575, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T013024-b5a050-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0496, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261214T013024-b5a050-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.68, "contribution": 0.0431, "direction": "supports", "explained_class": "bruteforce"} |
| E07.ATTACK-T1110#p1 | `INV-20261214T013024-b5a050-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E07.ATTACK-T1110.001#p2 | `INV-20261214T013024-b5a050-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E02.prediction | `INV-20261214T013024-b5a050-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9927, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T013024-b5a050-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9927, "sum_of_all_contributions": 0.7 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 38715 prompt + 1215 completion tokens, 36.94 s total (1.288 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.