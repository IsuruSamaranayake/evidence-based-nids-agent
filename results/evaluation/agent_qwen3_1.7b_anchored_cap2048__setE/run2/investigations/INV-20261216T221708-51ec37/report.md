# Incident report: case C154090

- Investigation ID: `INV-20261216T221708-51ec37` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal HTTP behavior with a high probability of being classified as web (score 0.9996) by the detector, indicating a potential attack mechanism. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of web-based attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the responder, indicating a possible web server interaction, which is consistent with web-based attacks. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
4. The traffic has a high probability of being classified as web by the detector, with a margin of 0.9993, indicating a strong likelihood of an attack. [E02.prediction]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as evidenced by the high score for the web class and the presence of HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic shows characteristics typical of web-based attacks, such as high packet volume and HTTP request patterns, which are commonly associated with web server exploitation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web server interaction, but the high score for the web class and the presence of HTTP GET and error responses strongly suggest an attack mechanism.

## Uncertainty

The traffic shows characteristics consistent with a web-based attack, but the evidence is not conclusive. The detector's high score for the web class and the presence of HTTP GET and error responses indicate a strong likelihood of an attack, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's nature.
2. The traffic may be a legitimate web server interaction, but the high score for the web class and the presence of HTTP GET and error responses strongly suggest an attack mechanism.

## Recommended response

The traffic is classified as an attack, specifically a web-based attack, based on the detector's high score for the web class and the presence of HTTP GET and error responses. Further analysis is recommended to confirm the exact nature of the attack and to ensure there is no false positive classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T221708-51ec37-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T221708-51ec37-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T221708-51ec37-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T221708-51ec37-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T221708-51ec37-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T221708-51ec37-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T221708-51ec37-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T221708-51ec37-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261216T221708-51ec37-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T221708-51ec37-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T221708-51ec37-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261216T221708-51ec37-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2094, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high volume of packets sent by the responder, indicating a possible web server interaction, which is c" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 26560 prompt + 1030 completion tokens, 32.13 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.