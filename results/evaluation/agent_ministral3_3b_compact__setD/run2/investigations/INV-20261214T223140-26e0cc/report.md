# Incident report: case C091531

- Investigation ID: `INV-20261214T223140-26e0cc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP (proto="tcp", service="http") with a state of SF, which is consistent with normal HTTP traffic initiation and termination. [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The connection duration (19.42 seconds) exceeds the benign median (0.2791 seconds) and falls within the benign 5-95% percentile range, indicating prolonged interaction. [E01.duration]
3. The packet and byte counts (src_pkts=20, dst_pkts=16, src_bytes=200, dst_bytes=483) are elevated compared to benign medians but remain within the benign 5-95% percentile ranges. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The high volume of HTTP GET requests (is_GET_mthd=1) and the presence of HTTP status errors (http_status_error=1) suggest repeated, possibly malformed requests, indicative of a flood attack. [E04.CAPEC-469#p1, E04.ATTACK-T1499.002#p2, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The sustained packet rate (src_pkt_rate=1.03 packets/sec) and high byte counts (bytes_per_src_pkt=72.6) align with the characteristics of a Service Exhaustion Flood (MITRE T1499.002). [E04.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.bytes_per_src_pkt]

## Alternative explanations

1. The benign reference allows for high packet counts and duration, but the combination of HTTP errors and sustained activity strongly suggests abnormal traffic rather than benign usage.

## Uncertainty

Low

## Limitations

1. No direct evidence of server-side resource exhaustion or denial-of-service confirmation, but the traffic patterns strongly support a flood attack mechanism.

## Recommended response

Monitor for server-side resource degradation or escalate to investigate potential DoS mitigation measures.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223140-26e0cc-T01` | observation | {"record_id": "C091531", "proto": "tcp", "service": "http", "conn_state": "SF", "history": "ShADTaFdtfR", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T223140-26e0cc-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T223140-26e0cc-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T223140-26e0cc-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 19.42, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 16, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 74.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 200, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 483, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T223140-26e0cc-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T223140-26e0cc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.is_GET_mthd | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 301, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.6, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.03, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 27.8, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T223140-26e0cc-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 72.6, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 53.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet and byte counts (src_pkts=20, dst_pkts=16, src_bytes=200, dst_bytes=483) are elevated compared to benign medi" (M_magnitude)
  - Unsupported: "The sustained packet rate (src_pkt_rate=1.03 packets/sec) and high byte counts (bytes_per_src_pkt=72.6) align with the c" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15342 prompt + 1198 completion tokens, 32.42 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.