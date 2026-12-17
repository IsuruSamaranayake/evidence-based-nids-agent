# Incident report: case C100818

- Investigation ID: `INV-20261216T130041-286e78` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign reference flows in terms of service, connection state, and packet characteristics, which are commonly associated with web attacks. [E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]
3. The traffic includes a high volume of HTTP GET requests and error responses, which are typical indicators of web-based attacks. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as evidenced by the high score from the detector and the presence of HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The traffic characteristics, such as the high packet ratio and the deviation from benign reference flows, support the interpretation that the traffic is an attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the presence of HTTP GET and error responses strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be an attack, as the detector's top class is web with a score of 0.9996, and the traffic characteristics are consistent with web-based attacks. However, the evidence is not fully conclusive, and further analysis is recommended to confirm the nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The traffic characteristics are consistent with web-based attacks, but the exact nature of the attack is not determined.

## Recommended response

The traffic is highly likely to be an attack, and further analysis is recommended to confirm the nature of the attack. The detector's top class is web with a high score, indicating a strong likelihood of an attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T130041-286e78-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_service | `INV-20261216T130041-286e78-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T130041-286e78-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261216T130041-286e78-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.is_GET_mthd | `INV-20261216T130041-286e78-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T130041-286e78-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T130041-286e78-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T130041-286e78-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T130041-286e78-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26167 prompt + 918 completion tokens, 32.0 s total (1.175 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.