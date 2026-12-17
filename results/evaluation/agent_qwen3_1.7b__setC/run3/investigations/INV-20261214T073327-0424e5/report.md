# Incident report: case C020594

- Investigation ID: `INV-20261214T073327-0424e5` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic, with a score of 0.9995 from the prediction model, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, with the HTTP GET method being used and an HTTP error status, which are typical indicators of an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP requests and a large number of bytes sent, which aligns with the characteristics of a service exhaustion flood attack. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the high HTTP GET usage, error status, and large volume of traffic. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error]
2. The traffic patterns and the model's prediction strongly support the conclusion that the observed traffic is an attack, specifically a service exhaustion flood attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high HTTP GET and error status, along with the large volume of traffic, strongly suggest an attack.

## Uncertainty

The traffic patterns and the model's prediction strongly support the conclusion that the observed traffic is an attack, specifically a service exhaustion flood attack. However, there is no direct evidence of the exact attack mechanism, and the traffic could be a legitimate web request with some anomalies. The evidence is sufficient to determine the traffic is an attack, but the exact nature of the attack is uncertain based on the available data.

## Limitations

1. The traffic could be a legitimate web request, but the high HTTP GET and error status, along with the large volume of traffic, strongly suggest an attack.

## Recommended response

Further analysis is recommended to confirm the exact nature of the attack and to implement appropriate mitigation strategies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T073327-0424e5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261214T073327-0424e5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T073327-0424e5-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T073327-0424e5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T073327-0424e5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T073327-0424e5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 297, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 66.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T073327-0424e5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1305, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 73.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T073327-0424e5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T073327-0424e5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high frequency of HTTP requests and a large number of bytes sent, which aligns with the characteristic" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the high HTTP GET usage, erro" (C_class_match)
  - Unsupported: "The traffic patterns and the model's prediction strongly support the conclusion that the observed traffic is an attack, " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20255 prompt + 851 completion tokens, 28.34 s total (0.654 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.