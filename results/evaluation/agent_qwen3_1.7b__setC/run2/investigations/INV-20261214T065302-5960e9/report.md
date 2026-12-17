# Incident report: case C159470

- Investigation ID: `INV-20261214T065302-5960e9` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high rate of packets sent by the originator (src_pkts=548) and a significant deviation from benign traffic patterns, with the destination receiving a large number of packets (dst_pkts=476). This is consistent with a flood attack, as the traffic patterns and connection state (R [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
2. The connection state is in RSTR (Reset), which is a common indicator of a flood attack, as it suggests that the responder has initiated a reset to terminate the connection, often due to excessive traffic. [E01.class_profile_conn_state, E01.history_flags]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high packet rates, the deviation from benign traffic patterns, and the RSTR connection state. This aligns with the MITRE ATT&CK T1499.002 (Service Exhaustion Flood) attack mechanism, which exploits the protocol [E06.ATTACK-T1499.002#p1, E06.ATTACK-T1499.002#p3, E02.prediction, E03.explanation]
2. The traffic patterns and the connection state are indicative of a targeted attack on a network service, as the originator sends a large number of packets with a high packet ratio, which is a characteristic of flood attacks. [E06.ATTACK-T1499.002#p1, E06.ATTACK-T1499.002#p3, E01.class_profile_dst_port, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive, but the high packet rates and deviation from benign traffic patterns strongly suggest an attack.

## Uncertainty

The evidence is strong, but the exact nature of the attack is not fully determined due to the lack of specific indicators of compromise (IoCs) and the absence of a clear sign of a specific attack vector. The traffic patterns and connection state are consistent with a flood attack, but further analysis is needed to confirm the exact attack mechanism and the target service.

## Limitations

1. The evidence does not include specific indicators of compromise (IoCs) or a clear sign of a specific attack vector.
2. The traffic patterns are consistent with a flood attack, but the exact attack mechanism is not fully determined.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate flood attacks. Monitor for unusual traffic patterns and connection states, and consider deploying rate-limiting or traffic filtering mechanisms to prevent excessive traffic on critical services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T065302-5960e9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 548, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T065302-5960e9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 476, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 96.6, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T065302-5960e9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 299680, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T065302-5960e9-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 8136, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 90.1, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261214T065302-5960e9-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.history_flags | `INV-20261214T065302-5960e9-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_R", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T065302-5960e9-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E06.ATTACK-T1499.002#p3 | `INV-20261214T065302-5960e9-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Another variation, known as an SSL renegotiation attack, takes advantage of a protocol feature in SSL/TLS. The SSL/TLS protocol suite includes mechanisms for the client and server to agree on an encryption algorithm to u..." |
| E02.prediction | `INV-20261214T065302-5960e9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.6486, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T065302-5960e9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6486, "sum_of_all_contributions": 0.4486,  |
| E01.class_profile_dst_port | `INV-20261214T065302-5960e9-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_proto | `INV-20261214T065302-5960e9-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 24408 prompt + 1637 completion tokens, 36.11 s total (0.817 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.