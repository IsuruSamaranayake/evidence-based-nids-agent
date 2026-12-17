# Incident report: case C029956

- Investigation ID: `INV-20261215T001833-398c0e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' indicates a normal, established, and terminated TCP connection, aligning with benign DNS traffic patterns (E01.record, E04.ZEEK-CONN-STATE-SF#p1). [E01.record, E04.ZEEK-CONN-STATE-SF#p1]
2. The packet counts (6 src_pkts, 5 dst_pkts) and payload metrics (45 src_bytes, 255 dst_bytes) fall within the benign 5-95% percentile ranges for DNS traffic (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The absence of HTTP activity (e.g., `is_GET_mthd=0`, `http_status_error=0`) and the benign share of DNS in training data (0.3994) support the benign classification (E01.is_GET_mthd, E01.class_profile_service). [E01.is_GET_mthd, E01.class_profile_service]

## Security interpretation

1. The observed DNS traffic is consistent with legitimate network activity, such as domain resolution queries, rather than an attack mechanism (E01.record, E01.class_profile_service). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_service, E01.class_profile_proto]
2. The detector’s SHAP values highlight that benign features (e.g., `service_dns`, `dst_port=53`) dominate the prediction, reinforcing the absence of malicious intent (E03.shap_service_dns, E03.shap_dst_port). [E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E03.shap_service_dns, E03.shap_dst_port]

## Alternative explanations

1. No contradictory evidence suggests alternative explanations such as a probe or flood attack, but further investigation of DNS query patterns (e.g., recursive queries, caching behavior) could provide additional context.

## Uncertainty

The assessment is highly confident (1.0 detector score) due to strong alignment with benign metrics, but no exhaustive DNS query analysis was performed to rule out edge cases like misconfigured DNS resolvers. Missing evidence includes detailed query content or recursive query history.

## Limitations

1. No HTTP or application-layer inspection of DNS query content (e.g., domain names, TTL settings).

## Recommended response

Monitor for repeated or anomalous DNS traffic patterns (e.g., excessive recursive queries) and consider additional DNS-specific logging if this connection is part of a larger network segment.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T001833-398c0e-T01` | observation | {"record_id": "C029956", "proto": "tcp", "service": "dns", "conn_state": "SF", "history": "ShADadFf", "dst_port": 53} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001833-398c0e-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261215T001833-398c0e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T001833-398c0e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T001833-398c0e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 45, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 27.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T001833-398c0e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 255, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 49.7, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261215T001833-398c0e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261215T001833-398c0e-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T001833-398c0e-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261215T001833-398c0e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T001833-398c0e-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E02.prediction | `INV-20261215T001833-398c0e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_service_dns | `INV-20261215T001833-398c0e-T03` | explanation | {"feature": "service_dns", "value": 1, "contribution": 0.0564, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261215T001833-398c0e-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0511, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 10990 prompt + 1206 completion tokens, 30.11 s total (0.457 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.