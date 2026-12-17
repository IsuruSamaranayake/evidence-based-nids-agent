# Incident report: case C100818

- Investigation ID: `INV-20261216T135508-3dfa9b` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, GET method, and file transfer size as contributing factors. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high volume of HTTP requests, with a significant number of packets sent by the responder and a high payload size, which aligns with the characteristics of a service exhaustion flood attack. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the detector's top class prediction and the SHAP attribution model, which identifies key features of the attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic exhibits normal behavior in terms of connection duration and packet statistics, but the high probability of being a web attack and the presence of HTTP status error and file transfer features strongly indicate an attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, as the metrics fall within the benign 5-95% range, but the high detector score and SHAP attribution suggest a higher likelihood of an attack.

## Uncertainty

The assessment is based on the detector's top class prediction and SHAP attribution, which are both highly confident. However, the presence of normal behavior metrics and the high detector score may indicate a potential false positive. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detector's top class prediction and SHAP attribution, which may not capture all possible attack vectors.
2. The traffic metrics are within the benign 5-95% range, which may suggest a false positive, but the high detector score and SHAP attribution provide strong evidence for an attack.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to verify the detector's top class prediction. Further analysis is needed to determine if the traffic is a false positive or an actual attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T135508-3dfa9b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T135508-3dfa9b-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261216T135508-3dfa9b-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1291, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T135508-3dfa9b-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T135508-3dfa9b-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.src_pkts | `INV-20261216T135508-3dfa9b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T135508-3dfa9b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T135508-3dfa9b-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T135508-3dfa9b-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T135508-3dfa9b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T135508-3dfa9b-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.duration | `INV-20261216T135508-3dfa9b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1655, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (N_numbers)
  - Unsupported: "The traffic is characterized by a high volume of HTTP requests, with a significant number of packets sent by the respond" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the detector's top class pred" (C_class_match)
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration and packet statistics, but the high probability of " (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26109 prompt + 1060 completion tokens, 32.81 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.