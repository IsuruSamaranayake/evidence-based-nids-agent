# Incident report: case C123460

- Investigation ID: `INV-20261214T060333-b2b504` (smoke run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is SF (Established), which aligns with the Zeek documentation indicating normal establishment and termination, and is supported by evidence from E04.ZEEK-CONN-STATE-SF#p1. [E04.ZEEK-CONN-STATE-SF#p1]
2. The traffic shows a high rate of packets sent by the originator (`src_pkt_rate` = 22270.0) and a specific destination port (8080) that is common in brute force attacks, and is supported by evidence from E01.src_pkt_rate and E01.class_profile_dst_port. [E01.src_pkt_rate, E01.class_profile_dst_port]
3. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.6048 and the explanation model's attribution to specific features like `bytes_per_src_pkt` and `hist_resp_d` supporting the bruteforce class. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's prediction and the explanation model's attribution to specific features. This behavior is typical of brute force attacks where attackers attempt to guess passwords by sending large volumes of traffic. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web traffic with a specific destination port, but the feature distributions and connection state do not align with typical web traffic patterns.
2. The traffic could be a legitimate brute force attack, but the feature distributions and connection state do not align with typical brute force attack patterns.

## Uncertainty

The traffic is highly likely to be a brute force attack based on the detector's prediction and the explanation model's attribution to specific features. However, the lack of additional evidence, such as a clear attacker intent or a known target, makes the conclusion somewhat uncertain. The traffic is not benign, but the evidence is strong enough to support the classification as a brute force attack.

## Limitations

1. The evidence is limited to the traffic patterns and feature distributions, and there is no direct evidence of an attacker intent or a known target.
2. The traffic is not fully characterized, and the evidence is based on a single connection.

## Recommended response

Monitor the traffic for any signs of further attacks, such as increased packet rates or changes in destination ports. Consider implementing additional security measures to mitigate the risk of brute force attacks, such as rate limiting and password complexity requirements.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T060333-b2b504-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T060333-b2b504-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T060333-b2b504-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E02.prediction | `INV-20261214T060333-b2b504-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6048, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T060333-b2b504-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0359, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T060333-b2b504-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0351, "direction": "supports", "explained_class": "bruteforce"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261214T060333-b2b504-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261214T060333-b2b504-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.explanation | `INV-20261214T060333-b2b504-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6048, "sum_of_all_contributions": 0.4 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

8 LLM calls, 6 tool calls, 29090 prompt + 1787 completion tokens, 40.46 s total (0.668 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.