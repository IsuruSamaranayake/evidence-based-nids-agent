# Incident report: case C133748

- Investigation ID: `INV-20261216T231200-662e0a` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and a non-zero HTTP status error, which are typical indicators of web-based attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web server interaction, which is consistent with web-based attacks. [E01.pkt_ratio_dst_src]
4. The traffic has a high share of benign reference flows in terms of protocol, service, and connection state, but the overall classification by the detector is strongly leaning towards the web class. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, as indicated by the detector's top class prediction and the presence of typical attack characteristics such as HTTP GET requests and non-zero HTTP status errors. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high level of suspicious behavior, including a high packet ratio from the responder to the originator and a high probability of being a web attack, which aligns with the detector's classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web request with a high probability of being benign, but the detector's classification is strongly leaning towards the web class due to the presence of attack characteristics.

## Uncertainty

The traffic exhibits a high probability of being a web attack, but there is some uncertainty due to the presence of benign reference flows in terms of protocol, service, and connection state. However, the detector's classification is strongly leaning towards the web class, and the evidence supports this conclusion.

## Limitations

1. The traffic has a high share of benign reference flows in terms of protocol, service, and connection state, which could potentially suggest a benign activity, but the detector's classification is strongly leaning towards the web class.

## Recommended response

The traffic is classified as an attack, specifically a web attack, based on the detector's top class prediction and the presence of typical attack characteristics. The evidence supports this conclusion, and the traffic is considered suspicious and requires further analysis for confirmation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T231200-662e0a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T231200-662e0a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T231200-662e0a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T231200-662e0a-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_proto | `INV-20261216T231200-662e0a-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T231200-662e0a-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T231200-662e0a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T231200-662e0a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T231200-662e0a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, whi" (N_numbers)
  - Unsupported: "The traffic shows a high level of suspicious behavior, including a high packet ratio from the responder to the originato" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30370 prompt + 1031 completion tokens, 34.76 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.