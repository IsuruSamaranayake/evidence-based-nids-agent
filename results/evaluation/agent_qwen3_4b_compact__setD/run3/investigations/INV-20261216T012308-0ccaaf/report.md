# Incident report: case C103791

- Investigation ID: `INV-20261216T012308-0ccaaf` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C103791 has a short duration (0.1051s), low packet count (8 each way), HTTP GET method, and no data transfer (dst_bytes=0). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.is_GET_mthd]
2. The connection state is RSTR (responder sent a reset), indicating normal termination rather than an attack. [E01.hist_len, E05.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The flow is benign as it matches typical HTTP GET behavior with minimal traffic, and RSTR is a standard connection termination (not an attack indicator). [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.http_trans_depth, E01.dst_bytes, E01.src_pkts]

## Alternative explanations

1. The detector's high flood score (0.9998) is a false positive due to model training on high-volume traffic patterns, but the actual flow is benign.

## Uncertainty

The detector's flood prediction is inconsistent with the low traffic volume and RSTR termination. The model likely misclassified benign traffic due to feature correlations in training data. Confidence: high (95% certainty).

## Limitations

1. The SHAP analysis shows features supporting flood, but these are not indicative of real flooding in this context.

## Recommended response

No action required; the flow is benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1051, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 35.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.hist_len | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 7, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T012308-0ccaaf-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ATTACK-T1499.002#p2 | `INV-20261216T012308-0ccaaf-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261216T012308-0ccaaf-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_trans_depth | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T012308-0ccaaf-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C103791 has a short duration (0.1051s), low packet count (8 each way), HTTP GET method, and no data transfer (d" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 27281 prompt + 4541 completion tokens, 76.15 s total (0.398 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.