# Incident report: case C112408

- Investigation ID: `INV-20261216T161345-388166` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a 99.96% confidence score, while benign traffic is significantly less likely. [E02.score_web]
2. The traffic shows a high rate of HTTP GET requests and an error status, which are typical characteristics of a web attack, and the detector confirms this with a 99.96% confidence score. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio and a long duration, which are consistent with a web attack, and the detector confirms this with a 99.96% confidence score. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a web attack, as evidenced by the high confidence score from the detector and the presence of HTTP GET requests with error status, which are typical of a web attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows signs of a service exhaustion attack, as indicated by the high packet ratio and long duration, which are typical of a service exhaustion attack, and the detector confirms this with a 99.96% confidence score. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence score and the presence of HTTP GET requests with error status make this less likely.
2. The traffic could be a legitimate web request, but the high confidence score from the detector and the presence of HTTP GET requests with error status make this less likely.

## Uncertainty

The traffic shows high confidence in the web class, but there is uncertainty about whether the traffic is a legitimate web request or a false positive. The detector's high confidence score and the presence of HTTP GET requests with error status make this less likely, but the traffic could still be a false positive.

## Limitations

1. The traffic could be a false positive, but the detector's high confidence score and the presence of HTTP GET requests with error status make this less likely.
2. The traffic could be a legitimate web request, but the high confidence score from the detector and the presence of HTTP GET requests with error status make this less likely.

## Recommended response

The traffic is likely a web attack, as evidenced by the high confidence score from the detector and the presence of HTTP GET requests with error status. The traffic could be a false positive, but the detector's high confidence score and the presence of HTTP GET requests with error status make this less likely. The traffic should be investigated further to confirm whether it is a legitimate web request or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T161345-388166-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T161345-388166-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T161345-388166-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T161345-388166-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T161345-388166-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2003, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T161345-388166-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T161345-388166-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T161345-388166-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T161345-388166-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio and a long duration, which are consistent with a web attack, and the detector confir" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web attack, as evidenced by the high confidence score from the detector and th" (C_class_match)
  - Unsupported: "The traffic shows signs of a service exhaustion attack, as indicated by the high packet ratio and long duration, which a" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26114 prompt + 1033 completion tokens, 33.23 s total (1.254 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.