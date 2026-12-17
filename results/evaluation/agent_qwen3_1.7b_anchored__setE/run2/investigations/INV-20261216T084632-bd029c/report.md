# Incident report: case C009927

- Investigation ID: `INV-20261216T084632-bd029c` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detector's top class prediction with a score of 0.9996 and a significant margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error statuses, which are typical characteristics of web-based attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high share of benign reference flows in terms of protocol and service, but the detector assigns it to the web class with a very high confidence score. [E01.class_profile_proto, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of high HTTP GET and error status features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows normal behavior in terms of connection duration and packet ratios, but the high confidence score from the detector suggests a potential attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence score and the presence of HTTP GET and error status features strongly support the web attack hypothesis.

## Uncertainty

The evidence is consistent with a web-based attack, but the detector's confidence score is extremely high, leaving room for interpretation. The traffic shows normal behavior in terms of connection duration and packet ratios, but the high confidence score from the detector suggests a potential attack mechanism. The evidence is sufficient to conclude the traffic is an attack, but the detector's confidence is so high that further human review is recommended to confirm the classification.

## Limitations

1. The evidence is consistent with a web-based attack, but the detector's confidence score is extremely high, leaving room for interpretation.
2. The traffic shows normal behavior in terms of connection duration and packet ratios, but the high confidence score from the detector suggests a potential attack mechanism.

## Recommended response

Human review is recommended to confirm the classification of the traffic as an attack, given the extremely high confidence score from the detector and the presence of typical web-based attack characteristics such as HTTP GET and error status features.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T084632-bd029c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T084632-bd029c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T084632-bd029c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T084632-bd029c-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T084632-bd029c-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T084632-bd029c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T084632-bd029c-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T084632-bd029c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.duration | `INV-20261216T084632-bd029c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1594, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.1, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T084632-bd029c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows normal behavior in terms of connection duration and packet ratios, but the high confidence score from " (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30341 prompt + 972 completion tokens, 34.67 s total (1.195 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.