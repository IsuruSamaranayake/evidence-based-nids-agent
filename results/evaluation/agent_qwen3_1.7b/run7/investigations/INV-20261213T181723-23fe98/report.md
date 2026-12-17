# Incident report: case C114204

- Investigation ID: `INV-20261213T181723-23fe98` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high HTTP status error rate (1) and a consistent HTTP GET method (1), aligning with web traffic characteristics. [E01.http_status_error, E01.is_GET_mthd]
2. The connection state is SF (Established and Terminated), and the traffic profile matches the expected behavior of web traffic in the benign reference data. [E01.class_profile_conn_state, E01.duration]
3. The traffic shows a high percentage of benign reference flows in terms of service, port, and connection state, but the model predicts a high probability of being in the 'web' class. [E01.class_profile_service, E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with benign web traffic, but the model's prediction of 'web' is highly confident, making it difficult to determine if the traffic is an attack. [E04.OWASP_XSS-1#p2, E04.CAPEC-469#p1, E02.prediction]
2. The traffic profile shows that the service and port are within the normal range for web traffic, and the packet and byte counts are within the expected range for a web session. [E05.ZEEK-CONN-STATE-SF#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The traffic could be benign web traffic with a high confidence prediction from the model.
2. The traffic could be a legitimate web session with normal behavior.

## Uncertainty

The evidence is insufficient to definitively determine if the traffic is an attack. The model's prediction is highly confident, but the traffic patterns are consistent with benign web traffic. The lack of clear indicators of an attack, such as unusual packet rates, authentication requirements, or a reply from the server, makes it difficult to confirm an attack. The evidence is not conclusive, and further analysis is needed to determine if the traffic is an attack or if the evidence is insufficient.

## Limitations

1. The model's prediction is highly confident, but the traffic patterns are consistent with benign web traffic.
2. The evidence does not provide clear indicators of an attack.

## Recommended response

Further analysis is needed to determine if the traffic is an attack or if the evidence is insufficient.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261213T181723-23fe98-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261213T181723-23fe98-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_conn_state | `INV-20261213T181723-23fe98-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261213T181723-23fe98-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1542, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.7, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261213T181723-23fe98-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_proto | `INV-20261213T181723-23fe98-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.OWASP_XSS-1#p2 | `INV-20261213T181723-23fe98-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-469#p1 | `INV-20261213T181723-23fe98-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261213T181723-23fe98-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T181723-23fe98-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261213T181723-23fe98-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T181723-23fe98-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261213T181723-23fe98-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21463 prompt + 1197 completion tokens, 34.8 s total (1.064 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.