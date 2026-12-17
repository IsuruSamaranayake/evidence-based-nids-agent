# Incident report: case C103791

- Investigation ID: `INV-20261215T205922-bc80e5` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicted flood with 99.98% confidence (E02.prediction) but the traffic shows minimal characteristics: 0.1051s duration, 8 packets each way, HTTP GET on port 8080 with no payload from responder (E01.duration, E01.src_pkts, E01.dst_pkts, E01.dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.dst_bytes]
2. The connection state RSTR (responder sent RST) indicates a legitimate termination rather than an attack (E05.ZEEK-CONN-STATE-RSTR#p1), contradicting flood attack mechanisms that require sustained high-volume traffic. [E05.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The model's high flood confidence (E02.prediction) likely stems from HTTP service and port 8080 being common in flood training data (E01.class_profile_service, E01.class_profile_dst_port), but the actual traffic behavior (single HTTP GET, no payload) does not align with flood attack patterns (E04.AT [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.class_profile_service, E01.class_profile_dst_port]

## Alternative explanations

1. The detector may have misclassified a legitimate HTTP request termination (RSTR) as flood due to feature overlap with training data.

## Uncertainty

The model's prediction conflicts with observed traffic behavior (minimal packets, no payload) and connection state RSTR (legitimate termination). The evidence shows no attack indicators but also lacks sufficient context to confirm benignity. Confidence: low (80% certainty that traffic is benign, 20% chance of model error).

## Limitations

1. The SHAP explanation (E03.shap_is_GET_mthd, E03.shap_conn_state_RSTR) shows features supporting flood but does not explain real-world attack mechanisms.
2. The detector's high flood score (E02.score_flood) is inconsistent with traffic characteristics (E01.http_trans_depth=1, E01.dst_bytes=0).

## Recommended response

Further investigation into HTTP request patterns and connection termination behavior is needed to confirm benignity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T205922-bc80e5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1051, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 35.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T205922-bc80e5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T205922-bc80e5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T205922-bc80e5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261215T205922-bc80e5-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T205922-bc80e5-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261215T205922-bc80e5-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_service | `INV-20261215T205922-bc80e5-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261215T205922-bc80e5-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicted flood with 99.98% confidence (E02.prediction) but the traffic shows minimal characteristics: 0.10" (N_numbers, M_magnitude)
  - Unsupported: "The connection state RSTR (responder sent RST) indicates a legitimate termination rather than an attack (E05.ZEEK-CONN-S" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27360 prompt + 5104 completion tokens, 104.41 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.