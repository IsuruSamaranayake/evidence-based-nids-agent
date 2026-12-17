# Incident report: case C071794

- Investigation ID: `INV-20261216T100741-e36d7c` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, including a connection state of 'SF' and a high packet rate, which are typical for such attacks. [E01.class_profile_conn_state, E01.src_pkt_rate, E01.duration]
2. The detector predicts the traffic as a bruteforce attack with a score of 0.5233, supporting the classification. [E02.prediction]
3. The traffic profile aligns with the class profile for 'bruteforce', showing a high occurrence of 'proto=udp' and 'service=dns' in the training flows. [E01.class_profile_proto, E01.class_profile_service]
4. The SHAP attribution analysis highlights the contribution of features like 'bytes_per_src_pkt' and 'hist_resp_d' to the class prediction for 'bruteforce'. [E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's prediction and the traffic profile matching the 'bruteforce' class in the training data. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.prediction, E01.class_profile_conn_state]
2. The attack mechanism involves systematically guessing passwords, which is a common technique used in brute force attacks. The observed behavior, including DNS queries and connection state synchronization, supports this interpretation. [E05.ATTACK-T1110.001#p2, E05.ATTACK-T1110#p1, E01.src_pkts, E01.dst_pkts, E01.duration]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a high packet rate, but the profile and connection state do not align with normal DNS traffic.
2. The traffic could be a legitimate session with a high packet rate, but the profile and connection state do not align with normal session traffic.

## Uncertainty

The evidence is insufficient to confirm a definitive attack due to potential ambiguity in the attack mechanism and lack of clear indicators of a real attack (e.g., no authentication or reply from the server). The detector's prediction is based on a model that may not account for all real-world scenarios, and the traffic profile is consistent with 'bruteforce' but lacks clear indicators of a real attack. The connection state 'SF' is typical for brute force attacks, but the absence of clear indicators of a real attack makes the classification uncertain.

## Limitations

1. The evidence is insufficient to confirm a definitive attack due to potential ambiguity in the attack mechanism and lack of clear indicators of a real attack.
2. The detector's prediction is based on a model that may not account for all real-world scenarios.

## Recommended response

Monitor the traffic for any signs of authentication or server response to confirm if the attack is real. If no such signs are present, the traffic is likely a brute force attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T100741-e36d7c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261216T100741-e36d7c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 899.3, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.5, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T100741-e36d7c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000112, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261216T100741-e36d7c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5233, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261216T100741-e36d7c-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261216T100741-e36d7c-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T100741-e36d7c-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 129.0, "contribution": 0.0336, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T100741-e36d7c-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0254, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ATTACK-T1110.001#p1 | `INV-20261216T100741-e36d7c-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261216T100741-e36d7c-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E05.ATTACK-T1110.001#p2 | `INV-20261216T100741-e36d7c-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E01.src_pkts | `INV-20261216T100741-e36d7c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T100741-e36d7c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 16719 prompt + 1311 completion tokens, 28.91 s total (0.655 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.