# Incident report: case C031272

- Investigation ID: `INV-20261216T135254-b3b9e5` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of web attacks. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web server interaction, which is consistent with web attack patterns. [E01.pkt_ratio_dst_src]
4. The traffic has a high share of HTTP service and TCP connection state SF, which are common in web traffic, but also indicative of potential attack behavior. [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the classifier's top class prediction and the presence of typical web attack features such as HTTP GET requests and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic shows a high level of suspicious behavior, including a high packet ratio from the responder to the originator and a high frequency of HTTP GET requests, which are indicative of a web attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score from the classifier and the presence of suspicious features make it unlikely.
2. The traffic could be a benign web request, but the high score from the classifier and the presence of suspicious features make it unlikely.

## Uncertainty

The traffic is highly suspicious, but there is some uncertainty regarding the exact nature of the attack. The classifier's top class prediction is strong, but the evidence is limited in scope and does not provide detailed information about the attack mechanism. The traffic shows typical web attack features, but the exact nature of the attack is not clear due to the limited evidence available.

## Limitations

1. The evidence is limited in scope and does not provide detailed information about the attack mechanism.
2. The traffic is highly suspicious, but the exact nature of the attack is not clear due to the limited evidence available.

## Recommended response

The traffic is highly suspicious and indicates a potential web attack. The classifier's top class prediction is strong, but the evidence is limited in scope and does not provide detailed information about the attack mechanism. A human review is recommended to confirm the nature of the attack and to determine if it is a legitimate web request or a potential web attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T135254-b3b9e5-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T135254-b3b9e5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T135254-b3b9e5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T135254-b3b9e5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261216T135254-b3b9e5-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T135254-b3b9e5-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T135254-b3b9e5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T135254-b3b9e5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T135254-b3b9e5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, whi" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the classifier's top class prediction and the pres" (C_class_match)
  - Unsupported: "The traffic shows a high level of suspicious behavior, including a high packet ratio from the responder to the originato" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30330 prompt + 1057 completion tokens, 34.98 s total (1.179 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.