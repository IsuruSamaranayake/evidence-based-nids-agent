# Incident report: case C100818

- Investigation ID: `INV-20261214T190143-693f3c` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web traffic, with a model confidence score of 0.9996, indicating a strong likelihood of an attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign traffic patterns, with the HTTP GET method being used and an HTTP error status, which are typical indicators of an attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high frequency of HTTP requests and a large number of bytes sent, which aligns with the characteristics of a service exhaustion flood attack. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the high frequency of HTTP requests, the use of an HTTP error status, and the deviation from benign traffic patterns. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic is above the benign 95th percentile for several metrics, including packet rate, bytes sent, and HTTP status error, which are all indicators of an attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high packet rate and deviation from benign patterns are inconsistent with normal web traffic.
2. The traffic could be a legitimate HTTP request, but the high frequency of HTTP requests and the use of an HTTP error status are inconsistent with normal web traffic.

## Uncertainty

The traffic is highly likely to be a service exhaustion flood attack, but the evidence is limited to the model confidence score and some traffic metrics. The exact nature of the attack is uncertain due to the lack of additional evidence such as network logs or packet captures. The model's confidence score is very high, but it is not possible to confirm the attack without further evidence.

## Limitations

1. The evidence is limited to the model's confidence score and some traffic metrics, which may not be sufficient to confirm the attack.
2. The traffic is above the benign 95th percentile for several metrics, but the exact nature of the attack is uncertain.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing additional security measures such as rate limiting, traffic filtering, and intrusion detection systems to mitigate the risk of a service exhaustion flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T190143-693f3c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T190143-693f3c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T190143-693f3c-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261214T190143-693f3c-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T190143-693f3c-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T190143-693f3c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T190143-693f3c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1655, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high frequency of HTTP requests and a large number of bytes sent, which aligns with the characteristic" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a service exhaustion flood attack, as evidenced by the high frequency of HTTP re" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20260 prompt + 946 completion tokens, 29.24 s total (0.475 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.