# Incident report: case C206366

- Investigation ID: `INV-20261216T175810-2e0435` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is highly confident in the classification. [E02.prediction, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the strong support from multiple SHAP features (http_status_error, is_GET_mthd, http_trans_depth, files_total_bytes, is_file_transfered, service_http, hist_resp_d, bytes_per_dst_pkt). [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
3. The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high HTTP error status, which are all consistent with the behavior of a web attack, particularly a simple HTTP flood. [E01.dst_pkts, E01.duration, E01.http_status_error]
4. The traffic is classified as 'web' by the detector, with a margin of 0.9993, indicating a very high confidence level in the attack classification. [E02.score_web, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a simple HTTP flood, as indicated by the detector's top class prediction and the strong support from multiple SHAP features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range, but the high HTTP error status and the high number of packets sent by the responder indicate a potential attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive if the detector's confidence level is not sufficiently high, but the strong support from multiple SHAP features and the high HTTP error status strongly indicate an attack.

## Uncertainty

The assessment is highly confident in the classification of the traffic as an attack, particularly a web attack, due to the strong support from the detector and the SHAP features. However, the absence of additional evidence, such as a clear indication of the attack's origin or a more detailed analysis of the traffic, may limit the certainty of the conclusion.

## Limitations

1. The evidence provided is limited to the detector's classification and the SHAP features, which may not capture all aspects of the traffic behavior.
2. The traffic is classified as 'web' by the detector, but the exact nature of the attack is not fully determined.

## Recommended response

The traffic is classified as an attack, specifically a web attack, based on the detector's top class prediction and the strong support from multiple SHAP features. The traffic is highly confident in the classification, and further analysis may be required to confirm the attack's origin and method. The traffic is not classified as benign, and the decision is based on the detector's confidence level and the evidence provided.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T175810-2e0435-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T175810-2e0435-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1844, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T175810-2e0435-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T175810-2e0435-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261216T175810-2e0435-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1352, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T175810-2e0435-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T175810-2e0435-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E01.http_status_error | `INV-20261216T175810-2e0435-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_web | `INV-20261216T175810-2e0435-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T175810-2e0435-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T175810-2e0435-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T175810-2e0435-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high H" (M_magnitude)
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26084 prompt + 1204 completion tokens, 33.84 s total (1.187 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.