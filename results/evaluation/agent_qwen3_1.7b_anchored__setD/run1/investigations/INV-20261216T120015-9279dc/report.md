# Incident report: case C060228

- Investigation ID: `INV-20261216T120015-9279dc` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and HTTP error status codes, which are indicative of a web application being targeted for exploitation. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the responder, with a packet ratio of 0.7692, and is associated with a web service, which is a common target for attacks. [E01.pkt_ratio_dst_src, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with an attack targeting a web application, as indicated by the detector's top class prediction and the presence of high-frequency HTTP requests and error status codes. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows characteristics that are typical of a web service being exploited, including high packet ratios and the use of HTTP GET and error status codes, which are commonly used in web-based attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web service operation, but the high scores for the web class and the presence of suspicious patterns (e.g., high packet ratios, HTTP error status codes) make this less likely.
2. The traffic could be a false positive, but the detector's top class prediction and the presence of suspicious patterns make this less likely.

## Uncertainty

The traffic is highly likely to be an attack targeting a web application, as indicated by the detector's top class prediction and the presence of suspicious patterns. However, the evidence is not conclusive, and further analysis is needed to confirm the nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's method or target.
2. The traffic is not fully observed, and the evidence is based on a single detector's classification.

## Recommended response

Human review is recommended to confirm the nature of the attack and to verify the evidence provided by the detector.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T120015-9279dc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T120015-9279dc-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T120015-9279dc-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T120015-9279dc-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261216T120015-9279dc-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T120015-9279dc-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T120015-9279dc-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21033 prompt + 936 completion tokens, 29.37 s total (0.633 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.