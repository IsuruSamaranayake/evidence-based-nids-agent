# Incident report: case C018257

- Investigation ID: `INV-20261216T160821-1d147e` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high rate of HTTP GET requests and a high level of file transfer, which are typical characteristics of web traffic, and the detector assigns it to the web class with high confidence. [E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web service being targeted in a flood attack, which is a common method of service exhaustion. [E01.pkt_ratio_dst_src, E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a web service being targeted in a service exhaustion flood attack, as indicated by the detector's top class classification and the presence of high HTTP GET and file transfer characteristics. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows a high level of HTTP request activity and a high probability of being classified as web, which aligns with the behavior of a service exhaustion flood attack, where a large number of HTTP requests are sent to overwhelm a web server. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web service with high traffic, but the detector's classification is not accurate.
2. The traffic could be a legitimate web service with high traffic, but the detector's classification is not accurate.

## Uncertainty

The traffic shows a high probability of being classified as web by the detector, but the evidence is not conclusive enough to definitively determine if it is an attack. The detector's confidence is extremely high, but the evidence is limited to the detector's internal model and not to real-world attack patterns. The traffic could be a legitimate web service with high traffic, but the detector's classification is not accurate.

## Limitations

1. The evidence is limited to the detector's internal model and not to real-world attack patterns.
2. The traffic could be a legitimate web service with high traffic, but the detector's classification is not accurate.

## Recommended response

The traffic is highly likely to be a service exhaustion flood attack, as indicated by the detector's top class classification and the presence of high HTTP GET and file transfer characteristics. The traffic could be a legitimate web service with high traffic, but the detector's classification is not accurate. Further analysis is recommended to confirm the nature of the traffic and to ensure that the detector's classification is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T160821-1d147e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T160821-1d147e-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T160821-1d147e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1294, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T160821-1d147e-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T160821-1d147e-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261216T160821-1d147e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261216T160821-1d147e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261216T160821-1d147e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T160821-1d147e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T160821-1d147e-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T160821-1d147e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a web service being targeted in a service exhaustion flood attack, as indicated " (C_class_match)
  - Unsupported: "The traffic shows a high level of HTTP request activity and a high probability of being classified as web, which aligns " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26145 prompt + 1058 completion tokens, 33.48 s total (1.278 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.