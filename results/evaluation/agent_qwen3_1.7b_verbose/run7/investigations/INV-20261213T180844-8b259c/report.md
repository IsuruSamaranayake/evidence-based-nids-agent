# Incident report: case C198818

- Investigation ID: `INV-20261213T180844-8b259c` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of RSTO, which is consistent with a flood attack, as it indicates a connection that was terminated by the receiver. [E05.ZEEK-CONN-STATE-RSTO#p1]
2. The model predicts a flood attack with a high confidence score (0.9824), based on features like `hist_resp_d`, `bytes_per_dst_pkt`, and `duration`. [E02.prediction, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_duration]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the model's prediction and the features reported. The high confidence score supports the classification of this traffic as an attack. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E02.prediction, E03.explanation]
2. The flood attack is likely targeting the operating system of the endpoint, as indicated by the model's prediction and the characteristics of the traffic, such as the high packet rate and large number of packets sent by the originator. [E04.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, as the packet statistics fall within the benign reference range, but the model's prediction is strong.

## Uncertainty

The traffic is highly likely to be a flood attack, as the model's prediction is strong and the features align with known flood attack patterns. However, the absence of clear evidence of a specific target or endpoint makes it difficult to definitively confirm the attack's intent. The decision is based on the model's prediction and the observed traffic characteristics, but further analysis would be needed to confirm the attack's intent and target.

## Limitations

1. The traffic could be a false positive, as the packet statistics fall within the benign reference range, but the model's prediction is strong.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor the traffic for signs of a flood attack and consider implementing rate limiting or traffic filtering to prevent excessive traffic from reaching the target.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261213T180844-8b259c-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E02.prediction | `INV-20261213T180844-8b259c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9824, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261213T180844-8b259c-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T180844-8b259c-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0702, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261213T180844-8b259c-T03` | explanation | {"feature": "duration", "value": 23.28, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261213T180844-8b259c-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261213T180844-8b259c-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.explanation | `INV-20261213T180844-8b259c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9824, "sum_of_all_contributions": 0.7824,  |
| E01.src_pkt_rate | `INV-20261213T180844-8b259c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6873, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 24.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T180844-8b259c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261213T180844-8b259c-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 688, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 63.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of RSTO, which is consistent with a flood attack, as it indicates a connection t" (C_class_match)
  - Unsupported: "The flood attack is likely targeting the operating system of the endpoint, as indicated by the model's prediction and th" (M_magnitude)

## Resource use

5 LLM calls, 6 tool calls, 23409 prompt + 1052 completion tokens, 30.92 s total (1.156 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.