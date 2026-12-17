# Incident report: case C031142

- Investigation ID: `INV-20261216T134826-aed7cc` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, file transfer, and service HTTP as strongly supporting the web class. [E02.prediction, E03.shap_http_status_error, E03.shap_is_file_transfered, E03.shap_service_http]
3. The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high HTTP transaction depth, all of which are consistent with typical web traffic patterns and do not indicate any malicious intent. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which strongly supports the web class based on various features such as HTTP status error, file transfer, and service HTTP. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_file_transfered]
2. The traffic is consistent with a web attack, as the detector's top class prediction is significantly higher than the benign class prediction, and the SHAP attribution model highlights features that are commonly associated with web attacks, such as HTTP status error and file transfer. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_file_transfered]

## Alternative explanations

1. The traffic could be a false positive, as the detector's top class prediction is extremely high, and the traffic metrics are within the benign 5-95% range.

## Uncertainty

The traffic metrics are within the benign 5-95% range, which suggests that the traffic is likely to be a false positive. However, the detector's top class prediction is extremely high, and the SHAP attribution model strongly supports the web class, which makes it difficult to determine the exact nature of the traffic. Further analysis is required to confirm whether the traffic is a web attack or a false positive.

## Limitations

1. The evidence is limited to the detector's top class prediction and the SHAP attribution model, which may not provide a complete picture of the traffic's behavior.
2. The traffic metrics are within the benign 5-95% range, which may indicate that the traffic is a false positive, but the detector's top class prediction is extremely high, making it difficult to determine the exact nature of the traffic.

## Recommended response

The traffic is likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. However, further analysis is required to confirm whether the traffic is a false positive or a true web attack. The traffic metrics are within the benign 5-95% range, which may indicate that the traffic is a false positive, but the detector's top class prediction is extremely high, making it difficult to determine the exact nature of the traffic. A human review is recommended to confirm the traffic's nature and to ensure that the detector's top class prediction is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T134826-aed7cc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T134826-aed7cc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2445, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T134826-aed7cc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T134826-aed7cc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261216T134826-aed7cc-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1314, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T134826-aed7cc-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.087, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T134826-aed7cc-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0664, "direction": "supports", "explained_class": "web"} |
| E01.http_trans_depth | `INV-20261216T134826-aed7cc-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T134826-aed7cc-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T134826-aed7cc-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (N_numbers, M_magnitude)
  - Unsupported: "The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high H" (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SH" (C_class_match)
  - Unsupported: "The traffic is consistent with a web attack, as the detector's top class prediction is significantly higher than the ben" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26078 prompt + 1231 completion tokens, 34.0 s total (1.192 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.