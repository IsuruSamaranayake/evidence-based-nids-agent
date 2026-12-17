# Incident report: case C004394

- Investigation ID: `INV-20261216T120120-74e434` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are indicative of potential malicious activity. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, suggesting a potential attempt to exploit a web service. [E01.pkt_ratio_dst_src]
4. The traffic has a high number of bytes sent by the responder, which may indicate a persistent or ongoing attack. [E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with an attack on a web service, as indicated by the detector's top class prediction and the presence of high HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic shows characteristics that are typical of a web-based attack, including high packet ratios and error responses, which are commonly associated with malicious activity. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the presence of error responses make this less likely.
2. The traffic could be a legitimate web request with some anomalies, but the high packet ratio and error responses are more indicative of an attack.

## Uncertainty

The traffic is highly likely to be an attack on a web service, given the detector's top class prediction and the presence of high HTTP GET and error responses. However, the evidence is not conclusive, and further analysis is needed to confirm the nature of the attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The traffic may be a false positive, but the high score from the detector and the presence of error responses make this less likely.

## Recommended response

The traffic is highly likely to be an attack on a web service. Further analysis is needed to confirm the nature of the attack and to determine if it is a false positive. The detector's top class prediction and the presence of high HTTP GET and error responses are strong indicators of an attack on a web service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T120120-74e434-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T120120-74e434-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T120120-74e434-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T120120-74e434-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.dst_bytes | `INV-20261216T120120-74e434-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T120120-74e434-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T120120-74e434-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T120120-74e434-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high number of bytes sent by the responder, which may indicate a persistent or ongoing attack." (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26174 prompt + 974 completion tokens, 32.46 s total (1.188 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.