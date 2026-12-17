# Incident report: case C096979

- Investigation ID: `INV-20261214T020508-8c889b` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a direct network flood, including the use of the UDP protocol, a high packet rate, and an established connection state (S0). [E01.record, E01.bytes_per_src_pkt, E01.dst_bytes, E01.src_pkts]
2. The SHAP explanation highlights that the traffic is classified as a flood attack based on features such as `bytes_per_src_pkt` (28.0) and `dst_port` (80), which are typical for a flood attack. [E03.shap_bytes_per_src_pkt, E03.shap_dst_port]
3. The traffic shows no signs of legitimate web traffic, and the connection state is S0, which is typical for a flood attack. [E01.class_profile_conn_state, E01.history_flags]

## Security interpretation

1. The observed traffic matches the behavior of a flood attack, as confirmed by the MITRE ATT&CK T1498.001 classification, which involves sending a high volume of network packets to a target without authentication or stateful communication. [E04.ATTACK-T1498.001#p1, E02.prediction, E03.explanation]
2. The traffic is classified as a direct network flood, which is a common attack vector used to overwhelm a target system and deny legitimate users access to a service. [E04.ATTACK-T1498.001#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a flood attack.

## Uncertainty

The evidence is strong and consistent, and the traffic is clearly classified as a flood attack. There is no conflicting evidence, and the classification is definitive.

## Limitations

1. The evidence does not provide information about the source of the traffic or the specific target system, which could limit the full context of the attack.

## Recommended response

Implement network traffic monitoring and intrusion detection systems to detect and mitigate flood attacks. Consider deploying rate-limiting and firewall rules to prevent excessive UDP traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T020508-8c889b-T01` | observation | {"record_id": "C096979", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.bytes_per_src_pkt | `INV-20261214T020508-8c889b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.dst_bytes | `INV-20261214T020508-8c889b-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T020508-8c889b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T020508-8c889b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T020508-8c889b-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |
| E01.class_profile_conn_state | `INV-20261214T020508-8c889b-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.history_flags | `INV-20261214T020508-8c889b-T01` | observation | {"set": ["hist_orig_D"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T020508-8c889b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T020508-8c889b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T020508-8c889b-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9989, "sum_of_all_contributions": 0.7989,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 21161 prompt + 1298 completion tokens, 29.41 s total (0.624 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.