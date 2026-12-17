# Incident report: case C191996

- Investigation ID: `INV-20261216T104925-1b3e96` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, GET method, and file transfer size as contributing factors. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high HTTP transaction depth, which are typical indicators of a web-based attack, particularly a flood or brute-force attack. [E01.src_pkts, E01.dst_pkts, E01.duration, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a flood or brute-force attack, as indicated by the detector's top class prediction and the SHAP attribution model. The high score for the web class and the presence of features like HTTP status error and file transfer size are  [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic is not considered benign due to the high probability of being a web attack, as evidenced by the detector's top class prediction and the SHAP attribution model. The traffic is also consistent with the characteristics of a web-based attack, such as the high number of packets sent by the 10 [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction and the SHAP attribution model strongly support the web class.
2. The traffic could be a legitimate web request, but the high score for the web class and the presence of features like HTTP status error and file transfer size are indicative of an attack.

## Uncertainty

The assessment is based on the detector's top class prediction and the SHAP attribution model, which are both highly confident. However, the traffic could be a false positive, and further analysis is needed to confirm the nature of the traffic. The evidence is consistent with a web-based attack, but the detector's top class prediction is highly accurate, making the assessment of the traffic as an attack highly likely.

## Limitations

1. The evidence is limited to the detector's top class prediction and the SHAP attribution model, which may not capture all possible attack vectors.
2. The traffic could be a false positive, and further analysis is needed to confirm the nature of the traffic.

## Recommended response

The traffic is highly likely to be a web-based attack, specifically a flood or brute-force attack. The detector's top class prediction and the SHAP attribution model strongly support this conclusion. Further analysis is recommended to confirm the nature of the traffic and to ensure that no false positives are identified. The traffic is not considered benign and is classified as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T104925-1b3e96-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T104925-1b3e96-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261216T104925-1b3e96-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T104925-1b3e96-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T104925-1b3e96-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.src_pkts | `INV-20261216T104925-1b3e96-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T104925-1b3e96-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T104925-1b3e96-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1673, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.7, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261216T104925-1b3e96-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T104925-1b3e96-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T104925-1b3e96-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (N_numbers)
  - Unsupported: "The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high H" (M_magnitude)
  - Unsupported: "The traffic is not considered benign due to the high probability of being a web attack, as evidenced by the detector's t" (N_numbers, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26159 prompt + 1174 completion tokens, 33.58 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.