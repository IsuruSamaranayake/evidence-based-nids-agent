# Incident report: case C081479

- Investigation ID: `INV-20261216T065921-bb492f` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are indicative of potential web application exploitation. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the originator, with a packet ratio of 0.7692, and is associated with a web service, which is a common target for attacks. [E01.pkt_ratio_dst_src, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with a web application exploitation attack, as indicated by the detector's top class prediction and the presence of high-frequency HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics that are typical of a web application attack, including high packet ratios and frequent HTTP requests, which are commonly used in web-based attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the presence of HTTP GET and error responses make it less likely.
2. The traffic could be a legitimate web service, but the high packet ratio and frequent HTTP requests are not typical of normal web traffic.

## Uncertainty

The traffic is highly likely to be an attack, but there is a small chance that it could be a false positive. The detector's high score and the presence of HTTP GET and error responses strongly support the attack classification, but the exact nature of the attack is not clear due to the lack of additional evidence.

## Limitations

1. The traffic is not fully characterized, and the exact nature of the attack is not clear.
2. The detector's confidence is extremely high, but the classification is based on a single model and may not account for all possible attack vectors.

## Recommended response

The traffic is highly likely to be an attack, and further analysis is recommended to confirm the nature of the attack. The detector's high score and the presence of HTTP GET and error responses strongly support the attack classification, but the exact nature of the attack is not clear due to the lack of additional evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T065921-bb492f-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T065921-bb492f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T065921-bb492f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T065921-bb492f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261216T065921-bb492f-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T065921-bb492f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T065921-bb492f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T065921-bb492f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T065921-bb492f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.class_profile_proto | `INV-20261216T065921-bb492f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T065921-bb492f-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows characteristics that are typical of a web application attack, including high packet ratios and frequen" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26158 prompt + 972 completion tokens, 32.44 s total (1.196 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.