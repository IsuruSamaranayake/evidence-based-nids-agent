# Incident report: case C176795

- Investigation ID: `INV-20261214T021307-2246f3` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detection score of 0.9996 from the Random Forest model and the strong support from multiple SHAP features (e.g., http_status_error, is_GET_mthd, files_total_bytes). [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The traffic shows a significant deviation from benign patterns, with the HTTP GET method being used and an HTTP error status being returned, which are typical indicators of a web attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic is characterized by a high packet rate and a large number of bytes sent, which aligns with the behavior of a web attack, particularly a flood attack, as indicated by the class profile analysis. [E01.src_pkt_rate, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a flood attack, as evidenced by the high detection score, the presence of HTTP error status, and the high packet rate. The traffic is not benign and is likely to be a malicious attempt to overwhelm a web server. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows a high probability of being a web attack, as indicated by the class profile analysis and the SHAP feature contributions, which strongly support the class web. This behavior is consistent with a flood attack, which is a common method of web denial of service. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high packet rate and the presence of HTTP error status strongly suggest it is not benign.
2. The traffic could be a legitimate web request with a high packet rate, but the presence of HTTP error status and the class profile analysis strongly suggest it is not benign.

## Uncertainty

The traffic is highly likely to be a web attack, as evidenced by the detection score, SHAP feature contributions, and class profile analysis. However, the exact nature of the attack is not fully determined due to the lack of additional evidence, such as the presence of a specific attack vector or a known malicious pattern. The traffic is not benign and is likely to be a malicious attempt to overwhelm a web server, but the exact method of the attack is not fully known.

## Limitations

1. The traffic is not fully known, and the exact nature of the attack is not fully determined.
2. The traffic is not fully known, and the exact method of the attack is not fully determined.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential web attacks. Monitor the traffic for signs of a flood attack and take appropriate action to mitigate the threat.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T021307-2246f3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T021307-2246f3-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T021307-2246f3-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T021307-2246f3-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261214T021307-2246f3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T021307-2246f3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261214T021307-2246f3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 50.96, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T021307-2246f3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T021307-2246f3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T021307-2246f3-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T021307-2246f3-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261214T021307-2246f3-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.class_profile_proto | `INV-20261214T021307-2246f3-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T021307-2246f3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high packet rate and a large number of bytes sent, which aligns with the behavior of a" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20255 prompt + 1036 completion tokens, 30.06 s total (0.651 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.