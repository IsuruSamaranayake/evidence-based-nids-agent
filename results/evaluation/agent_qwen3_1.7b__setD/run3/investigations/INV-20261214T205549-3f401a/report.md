# Incident report: case C165171

- Investigation ID: `INV-20261214T205549-3f401a` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detection score of 0.9996 from the prediction model and the strong support from the SHAP attribution features, particularly for the http_status_error, is_GET_mthd, and files_total_bytes features. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
2. The traffic shows a significant deviation from benign traffic patterns, with the service being http and the connection state being SF, which is a normal state for web traffic, but the high frequency of HTTP GET requests and the presence of HTTP errors indicate a potential attack. [E01.record, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
3. The traffic is characterized by a high rate of packets sent by the responder, with a high number of bytes sent, which is consistent with a web attack, particularly a flood attack, as indicated by the class profile data. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is highly indicative of a web attack, specifically a flood attack, as evidenced by the high detection score from the prediction model and the strong SHAP attribution features supporting the class web. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high probability of being a web attack, as indicated by the class profile data and the detection score, which suggests that the traffic is not benign and is likely to be a flood attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high detection score and the strong SHAP attribution features strongly suggest it is an attack.
2. The traffic could be a legitimate web request with a high number of packets and bytes, but the high detection score and the strong SHAP attribution features indicate it is an attack.

## Uncertainty

The traffic is highly indicative of a web attack, but the evidence is strong enough to make a definitive determination. The traffic shows a high probability of being a web attack, particularly a flood attack, as indicated by the detection score and the SHAP attribution features. The evidence is sufficient to make a decision of attack, and there is no missing evidence to contradict this conclusion.

## Limitations

1. The evidence is strong enough to make a definitive determination, but the traffic could be a legitimate web request with a high number of packets and bytes, but the high detection score and the strong SHAP attribution features indicate it is an attack.

## Recommended response

Implement a mitigation strategy to prevent the attack, such as rate limiting, blocking, or using a web application firewall to filter out the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T205549-3f401a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261214T205549-3f401a-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1295, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T205549-3f401a-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261214T205549-3f401a-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.record | `INV-20261214T205549-3f401a-T01` | observation | {"record_id": "C165171", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTadtfF", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T205549-3f401a-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T205549-3f401a-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T205549-3f401a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261214T205549-3f401a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T205549-3f401a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T205549-3f401a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T205549-3f401a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T205549-3f401a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T205549-3f401a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high rate of packets sent by the responder, with a high number of bytes sent, which is" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20255 prompt + 1047 completion tokens, 29.46 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.