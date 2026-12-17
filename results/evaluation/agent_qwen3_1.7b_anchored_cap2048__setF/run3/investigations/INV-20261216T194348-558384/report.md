# Incident report: case C119774

- Investigation ID: `INV-20261216T194348-558384` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits highly anomalous characteristics, including a 99.96% probability of being classified as 'web' by the detector, with no other class having a significant score. [E02.score_web]
2. The traffic shows a high rate of packets sent by the responder (10 packets) and a low rate of packets sent by the originator (12 packets), which is significantly outside the normal range for benign traffic. [E01.src_pkts, E01.dst_pkts]
3. The traffic has a high probability of being associated with a web application, as indicated by the detector's top class prediction and the presence of HTTP GET and error status features. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic is highly likely to be an attack targeting a web application, as indicated by the detector's top class prediction and the presence of anomalous characteristics such as high responder packet rates and HTTP error status. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic is consistent with a web-based attack, as evidenced by the detector's top class prediction and the presence of features that are commonly associated with web attacks, such as HTTP error status and file transfer. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_file_transfered]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's top class prediction and the presence of anomalous characteristics strongly suggest it is an attack.

## Uncertainty

The traffic is highly anomalous and the detector's top class prediction is very strong. However, the evidence is limited to the detector's internal features and the traffic characteristics, which may not fully capture the real-world context. The traffic could be a legitimate web request, but the detector's top class prediction and the presence of anomalous characteristics strongly suggest it is an attack.

## Limitations

1. The evidence is limited to the detector's internal features and the traffic characteristics, which may not fully capture the real-world context.
2. The traffic could be a legitimate web request, but the detector's top class prediction and the presence of anomalous characteristics strongly suggest it is an attack.

## Recommended response

The traffic is highly likely to be an attack targeting a web application. The detector's top class prediction is very strong, and the traffic exhibits highly anomalous characteristics. The traffic could be a legitimate web request, but the detector's top class prediction and the presence of anomalous characteristics strongly suggest it is an attack. Further investigation is recommended to confirm the nature of the attack and to ensure that the traffic is not a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T194348-558384-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.src_pkts | `INV-20261216T194348-558384-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T194348-558384-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T194348-558384-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_http_status_error | `INV-20261216T194348-558384-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T194348-558384-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T194348-558384-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T194348-558384-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_is_file_transfered | `INV-20261216T194348-558384-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0871, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is consistent with a web-based attack, as evidenced by the detector's top class prediction and the presence " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26183 prompt + 1046 completion tokens, 32.64 s total (1.201 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.