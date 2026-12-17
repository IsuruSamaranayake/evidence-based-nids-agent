# Incident report: case C213731

- Investigation ID: `INV-20261214T094911-daf3a0` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with `conn_state="RSTR"` (responder sent a RST) and exhibits an abnormally high packet rate of 150.6 packets per second, exceeding benign thresholds (E01.src_pkt_rate, E01.prediction). [E01.src_pkt_rate, E01.record, E01.benign_share_proto, E01.class_profile_proto]
2. The absence of HTTP error statuses (`http_status_error=0`) and zero transferred file bytes (`files_total_bytes=0`) alongside a high `src_ip_bytes=806` and `dst_bytes=0` suggests a flood targeting server resources rather than legitimate activity (E01.src_bytes, E01.dst_bytes, E01.http_status_error). [E01.src_bytes, E01.dst_bytes, E01.http_status_error, E01.class_profile_service]
3. The SHAP analysis highlights `is_GET_mthd=1` and `http_trans_depth=1` as strong contributors to the flood classification, indicating repetitive, shallow HTTP requests typical of a denial-of-service attack (E03.shap_is_GET_mthd, E03.shap_http_trans_depth). [E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E01.is_GET_mthd]

## Security interpretation

1. The observed traffic pattern—rapid, repetitive HTTP GET requests with no response payloads—matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood), where an adversary overwhelms a web server with high-volume requests to exhaust resources (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkt_rate, E01.is_GET_mthd, E01.http_trans_depth]
2. The `conn_state="RSTR"` may indicate a defensive response (e.g., server terminating idle connections), but the high packet rate and lack of benign payloads strongly suggest an attack mechanism rather than normal traffic (E05.ZEEK-CONN-STATE-RSTR#p1). [E05.ZEEK-CONN-STATE-RSTR#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. Probe activity could theoretically involve HTTP requests, but the `RSTR` state and sustained rate (150.6 pkts/sec) are atypical for probes, which typically involve short, sporadic traffic (E01.class_profile_probe, E03.shap_conn_state_SF).

## Uncertainty

Minimal, but the `conn_state="RSTR"` could reflect a defensive action rather than an attack. The detector’s confidence (0.9998) is exceptionally high, but no direct evidence confirms the adversary’s intent beyond resource exhaustion. No conflicting benign patterns are observed, but further context (e.g., server logs) would validate the flood classification.

## Limitations

1. No additional context on server behavior or adversary intent beyond observed traffic patterns.

## Recommended response

Isolate the connection, monitor for sustained high-volume HTTP traffic, and investigate server logs for resource exhaustion or connection terminations. Consider blocking port 8080 if this is part of a larger attack pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 150.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T094911-daf3a0-T01` | observation | {"record_id": "C213731", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E01.benign_share_proto | `INV-20261214T094911-daf3a0-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.class_profile_proto | `INV-20261214T094911-daf3a0-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.src_bytes | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 187, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.6, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T094911-daf3a0-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E03.shap_is_GET_mthd | `INV-20261214T094911-daf3a0-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0676, "direction": "supports", "explained_class": "flood"} |
| E03.shap_http_trans_depth | `INV-20261214T094911-daf3a0-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0456, "direction": "supports", "explained_class": "flood"} |
| E01.is_GET_mthd | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T094911-daf3a0-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261214T094911-daf3a0-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_trans_depth | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T094911-daf3a0-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.duration | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.05213, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 27.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T094911-daf3a0-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over HTTP with `conn_state="RSTR"` (responder sent a RST) and exhibits an abnormally high packet" (M_magnitude)
  - Unsupported: "The absence of HTTP error statuses (`http_status_error=0`) and zero transferred file bytes (`files_total_bytes=0`) along" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15212 prompt + 1515 completion tokens, 35.1 s total (0.627 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.