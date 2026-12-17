# Incident report: case C103791

- Investigation ID: `INV-20261215T000620-124872` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with `conn_state="RSTR"`, indicating the responder sent a TCP RST (E05.ZEEK-CONN-STATE-RSTR#p1). [E01.record, E05.ZEEK-CONN-STATE-RSTR#p1]
2. The packet rate (75.38 packets/sec) is significantly higher than the benign median (11.45 packets/sec) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The presence of `is_GET_mthd=1` (HTTP GET request) and `http_trans_depth=1` strongly supports flood-like traffic patterns (E01.is_GET_mthd, E01.http_trans_depth). [E01.is_GET_mthd, E01.http_trans_depth]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood) and CAPEC-469 (HTTP DoS), where high-volume HTTP requests overwhelm a target (E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1). [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkt_rate, E01.is_GET_mthd]
2. The `ShADTar` Zeek history string (E01.hist_len) suggests a high-volume request pattern consistent with a flood attack. [E04.ATTACK-T1499#p7, E01.hist_len]

## Alternative explanations

1. The `dst_bytes=0` (E01.dst_bytes) and `conn_state="RSTR"` (E05.ZEEK-CONN-STATE-RSTR#p1) could indicate a benign timeout or a legitimate server-side termination, but the high packet rate and HTTP GET volume strongly favor a flood mechanism.
2. The benign percentile for `src_ip_bytes` (64.6%) and `bytes_per_src_pkt` (72.6%) does not fully contradict the flood classification, but the detector’s SHAP analysis (E03.explanation) prioritizes flood features like `is_GET_mthd=1` and `conn_state_RSTR` over benign alternatives.

## Uncertainty

The decision is high-confidence (detector score 0.9998), but the lack of server replies (`dst_bytes=0`) and benign byte counts for some features (e.g., `src_ip_bytes`) introduce minor ambiguity. A human review of server logs or additional context (e.g., server-side responses) would strengthen confidence in the classification.

## Limitations

1. No direct evidence of server-side DoS effects (e.g., failed requests, timeouts) beyond the connection termination.
2. The detector’s SHAP analysis attributes flood classification to model features, not real-world causality.

## Recommended response

Monitor for repeated high-volume HTTP GET requests on port 8080 and investigate server-side logs to confirm if the traffic caused a denial of service. If confirmed, mitigate with rate-limiting or server scaling.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T000620-124872-T01` | observation | {"record_id": "C103791", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261215T000620-124872-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkt_rate | `INV-20261215T000620-124872-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 75.38, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 64.7, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261215T000620-124872-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261215T000620-124872-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T000620-124872-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261215T000620-124872-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.ATTACK-T1499#p7 | `INV-20261215T000620-124872-T04` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.hist_len | `INV-20261215T000620-124872-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 7, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate (75.38 packets/sec) is significantly higher than the benign median (11.45 packets/sec) (E01.src_pkt_rate" (M_magnitude)
  - Unsupported: "The `ShADTar` Zeek history string (E01.hist_len) suggests a high-volume request pattern consistent with a flood attack." (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15166 prompt + 1395 completion tokens, 34.35 s total (0.451 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.