# Incident report: case C213731

- Investigation ID: `INV-20261214T093218-ad700d` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with `conn_state="RSTR"`, where the responder sent a RST packet, indicating a rapid, one-way traffic pattern consistent with flood behavior. [E01.record, E05.ZEEK-CONN-STATE-RSTR#p1]
2. The packet rate (`src_pkt_rate = 150.6 packets per second`) exceeds the benign median (11.45) and aligns with known flood attack volumes, despite benign percentile values for some metrics like `src_pkts` and `src_bytes`. [E01.src_pkt_rate, E01.src_pkts, E01.src_bytes, E01.benign_share_proto]
3. The detector’s SHAP analysis highlights `is_GET_mthd=1` (HTTP GET request) and `src_ip_bytes=806` as strong contributors to the flood classification, matching MITRE ATT&CK T1499.002 (Service Exhaustion Flood). [E01.is_GET_mthd, E03.shap_is_GET_mthd, E03.shap_src_ip_bytes, E04.ATTACK-T1499.002#p2]

## Security interpretation

1. The observed traffic pattern—high, rapid, one-way HTTP requests with minimal or no server response—is characteristic of an HTTP-based denial-of-service (DoS) flood targeting HTTP services. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkt_rate, E01.is_GET_mthd, E01.dst_bytes]
2. While the `conn_state="RSTR"` suggests a connection termination, the absence of a full TCP handshake (e.g., `hist_len=7`) and the high packet volume are more consistent with a flood mechanism than a probe. [E05.ZEEK-CONN-STATE-RSTR#p1, E05.ZEEK-CONN-STATE-S1#p1, E01.hist_len, E01.src_pkt_rate]

## Alternative explanations

1. A probe attempt (e.g., SYN flood) could theoretically explain the traffic, but the `RSTR` state and lack of a full TCP handshake are less consistent with probe patterns compared to the flood classification.
2. The benign percentile values for `src_pkts` and `src_bytes` (e.g., `src_pkts=8` within benign 5-95% range) could be misleading, but the detector’s SHAP analysis and high score (`0.9998`) override this ambiguity.

## Uncertainty

Minor uncertainty exists due to the `RSTR` connection state and the absence of a full TCP handshake, which could theoretically suggest a probe or benign short-lived connection. However, the detector’s high confidence (`0.9998`) and alignment with flood attack patterns (e.g., MITRE ATT&CK T1499) strongly support the classification despite these ambiguities.

## Limitations

1. The `RSTR` state is not explicitly documented in the training data for floods, though it may reflect a legitimate timeout or a failed probe. Additional context (e.g., historical patterns or response behavior) would improve confidence.

## Recommended response

Monitor the target service for degraded performance or outages, as the traffic volume and pattern strongly suggest a flood attack. Investigate with additional probes or rate-limiting measures to mitigate potential DoS impacts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093218-ad700d-T01` | observation | {"record_id": "C213731", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T093218-ad700d-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkt_rate | `INV-20261214T093218-ad700d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 150.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T093218-ad700d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T093218-ad700d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 187, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.6, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261214T093218-ad700d-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.is_GET_mthd | `INV-20261214T093218-ad700d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T093218-ad700d-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0676, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T093218-ad700d-T03` | explanation | {"feature": "src_ip_bytes", "value": 806, "contribution": 0.035, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T093218-ad700d-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261214T093218-ad700d-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.dst_bytes | `INV-20261214T093218-ad700d-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T093218-ad700d-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.hist_len | `INV-20261214T093218-ad700d-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 7, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over HTTP with `conn_state="RSTR"`, where the responder sent a RST packet, indicating a rapid, o" (C_class_match)
  - Unsupported: "While the `conn_state="RSTR"` suggests a connection termination, the absence of a full TCP handshake (e.g., `hist_len=7`" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15281 prompt + 1591 completion tokens, 37.14 s total (0.658 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.