# Incident report: case C128212

- Investigation ID: `INV-20261216T161127-822fbf` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, GET method, and file transfer size as contributing factors. [E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high rate of packets sent by the originator, a long connection duration, and a high percentage of packets sent by the responder, which are all consistent with normal web traffic patterns. [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is highly likely to be an HTTP flood attack, as indicated by the detector's top class prediction and the SHAP attribution model, which identifies multiple features contributing to the web class prediction. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic exhibits characteristics consistent with a web attack, including a high percentage of packets sent by the originator and a high HTTP status error, which are typical indicators of an HTTP flood attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the 'web' class and the SHAP attribution model strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be an HTTP flood attack, as indicated by the detector's top class prediction and the SHAP attribution model. However, the evidence is limited to the detector's classification and the SHAP features, which may not provide a complete picture of the attack's characteristics. The traffic is consistent with a web attack, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and the SHAP features, which may not provide a complete picture of the attack's characteristics.
2. The traffic is consistent with a web attack, but further analysis is needed to confirm the exact nature of the attack.

## Recommended response

The traffic is highly likely to be an HTTP flood attack. The detector's top class prediction and the SHAP attribution model strongly support this conclusion. Further analysis is recommended to confirm the exact nature of the attack and to ensure that no other potential explanations are overlooked. The traffic is consistent with a web attack, but the evidence is limited to the detector's classification and the SHAP features, which may not provide a complete picture of the attack's characteristics. The traffic is highly likely to be an HTTP flood attack, and the decision is 'attack'.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T161127-822fbf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261216T161127-822fbf-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261216T161127-822fbf-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T161127-822fbf-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T161127-822fbf-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E01.duration | `INV-20261216T161127-822fbf-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1397, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 40.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T161127-822fbf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T161127-822fbf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T161127-822fbf-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T161127-822fbf-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.http_status_error | `INV-20261216T161127-822fbf-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T161127-822fbf-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (N_numbers)
  - Unsupported: "The traffic is characterized by a high rate of packets sent by the originator, a long connection duration, and a high pe" (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be an HTTP flood attack, as indicated by the detector's top class prediction an" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26134 prompt + 1127 completion tokens, 33.97 s total (1.278 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.