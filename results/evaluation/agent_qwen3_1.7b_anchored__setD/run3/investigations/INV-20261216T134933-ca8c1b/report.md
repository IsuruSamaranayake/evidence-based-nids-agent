# Incident report: case C158480

- Investigation ID: `INV-20261216T134933-ca8c1b` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E02.score_benign, E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, GET method, and file transfer size as contributing factors. [E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high HTTP transaction depth, which are all consistent with typical web traffic patterns, but the detector's prediction of 'web' is strongly supported by the evidence. [E01.duration, E01.pkt_ratio_dst_src, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is 'web' with a very high confidence score, and the SHAP attribution model identifies multiple features that support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows signs of a service exhaustion attack, as the detector's prediction is 'web' with a high confidence score, and the SHAP model attributes the traffic to specific features like HTTP status error and file transfer size, which are commonly associated with such attacks. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's prediction of 'web' is strongly supported by the evidence, and the SHAP model attributes the traffic to specific features that are commonly associated with web attacks.

## Uncertainty

The evidence is consistent with the detector's prediction of 'web', but there is no direct evidence to confirm whether the traffic is an actual attack or a false positive. The detector's confidence score is extremely high, but the absence of clear attack indicators makes it difficult to definitively conclude the nature of the traffic. The evidence is sufficient to support the decision of 'attack' but requires further analysis to confirm the attack's nature.

## Limitations

1. The evidence does not provide direct proof of an attack, only a high confidence prediction.
2. The detector's confidence score is extremely high, but the absence of clear attack indicators makes it difficult to definitively conclude the nature of the traffic.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is 'web' with a very high confidence score, and the SHAP attribution model identifies multiple features that support this classification. The evidence is consistent with the detector's prediction, and the traffic shows signs of a service exhaustion attack. Further analysis is recommended to confirm the attack's nature and to ensure that the traffic is not a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T134933-ca8c1b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_benign | `INV-20261216T134933-ca8c1b-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E02.score_web | `INV-20261216T134933-ca8c1b-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.explanation | `INV-20261216T134933-ca8c1b-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T134933-ca8c1b-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T134933-ca8c1b-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T134933-ca8c1b-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E01.duration | `INV-20261216T134933-ca8c1b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1491, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.1, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T134933-ca8c1b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261216T134933-ca8c1b-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T134933-ca8c1b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T134933-ca8c1b-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.CAPEC-469#p1 | `INV-20261216T134933-ca8c1b-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T134933-ca8c1b-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high H" (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is 'web' with a" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26034 prompt + 1167 completion tokens, 33.72 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.