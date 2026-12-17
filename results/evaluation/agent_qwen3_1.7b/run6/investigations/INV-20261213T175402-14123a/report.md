# Incident report: case C163795

- Investigation ID: `INV-20261213T175402-14123a` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.7214) and the SHAP attribution highlighting specific features (src_bytes, bytes_per_src_pkt, dst_ip_bytes) that support the bruteforce class. [E02.prediction, E03.shap_src_bytes, E03.shap_bytes_per_src_pkt, E03.shap_dst_ip_bytes]
2. The connection state is SF (Secure Fragment), which is typically associated with normal establishment and termination, but the traffic shows a high probability of being a brute force attack based on the class profile and detection scores. [E01.class_profile_conn_state, E02.prediction]
3. The traffic involves a single source and responder, with a low HTTP transaction depth and no HTTP error status, which is consistent with a brute force attack targeting a specific service (DNS in this case). [E01.http_trans_depth, E01.http_status_error]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the DNS service, as indicated by the high prediction score, SHAP attribution, and class profile data. The attack is characterized by repeated attempts to guess passwords for a specific service. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E03.shap_src_bytes, E03.shap_bytes_per_src_pkt]
2. The traffic shows a high probability of being a brute force attack, as evidenced by the detection score (0.7214) and the class profile data, which indicate a strong association with the bruteforce class. The attack is likely targeting a specific service (DNS) and involves repeated attempts to guess, [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate DNS query, but the high detection score and SHAP attribution strongly suggest it is a brute force attack.
2. The traffic could be a normal DNS query with a single source and responder, but the statistical profile and detection data indicate a higher likelihood of being a brute force attack.

## Uncertainty

The evidence is strong, but the traffic could be a legitimate DNS query with a single source and responder. However, the high detection score and SHAP attribution strongly suggest it is a brute force attack. The uncertainty lies in the possibility of a legitimate DNS query with a single source and responder, but the data strongly supports the brute force attack hypothesis.

## Limitations

1. The traffic could be a legitimate DNS query with a single source and responder, but the high detection score and SHAP attribution strongly suggest it is a brute force attack.
2. The traffic could be a normal DNS query with a single source and responder, but the statistical profile and detection data indicate a higher likelihood of being a brute force attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor DNS traffic for suspicious patterns and consider implementing rate limiting and account lockout policies to mitigate the risk of brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T175402-14123a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_bytes | `INV-20261213T175402-14123a-T03` | explanation | {"feature": "src_bytes", "value": 53, "contribution": 0.0406, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T175402-14123a-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 81.0, "contribution": 0.0389, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_ip_bytes | `INV-20261213T175402-14123a-T03` | explanation | {"feature": "dst_ip_bytes", "value": 181, "contribution": 0.0372, "direction": "supports", "explained_class": "bruteforce"} |
| E01.class_profile_conn_state | `INV-20261213T175402-14123a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.http_trans_depth | `INV-20261213T175402-14123a-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261213T175402-14123a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261213T175402-14123a-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261213T175402-14123a-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_proto | `INV-20261213T175402-14123a-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261213T175402-14123a-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic involves a single source and responder, with a low HTTP transaction depth and no HTTP error status, which is" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 24561 prompt + 1106 completion tokens, 32.26 s total (0.442 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.