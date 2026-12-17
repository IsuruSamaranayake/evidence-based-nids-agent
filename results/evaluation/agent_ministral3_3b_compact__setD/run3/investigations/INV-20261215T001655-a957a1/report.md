# Incident report: case C096138

- Investigation ID: `INV-20261215T001655-a957a1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated) is common in benign flows but also aligns with flood-like traffic patterns, such as those observed in Direct Network Floods (E04.ATTACK-T1498.001#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. The packet rate (0.0814 packets/sec) and low bytes per packet (40.5) are below the benign 5th percentile, suggesting atypical traffic volume and payload distribution (E01.src_pkt_rate, E01.bytes_per_src_pkt). [E01.src_pkt_rate, E01.bytes_per_src_pkt]
3. The absence of HTTP activity (no `GET` method or file transfers) and the use of port 443 (common for HTTPS) complicates classification, as flood attacks may target non-HTTP services (E01.is_GET_mthd, E01.http_trans_depth, E01.class_profile_dst_port). [E01.is_GET_mthd, E01.http_trans_depth, E01.class_profile_dst_port]

## Security interpretation

1. The traffic could represent a **Direct Network Flood (T1498.001)** targeting a non-HTTP service, given the rapid packet rate and lack of HTTP interactions (E04.ATTACK-T1498.001#p1, E01.src_pkt_rate). [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate]
2. Alternatively, the traffic may be benign if the connection involves a short-lived, non-HTTP exchange (e.g., DNS, TLS handshake), but the low payload and high packet rate remain suspicious (E01.src_bytes, E01.dst_bytes). [E05.ZEEK-CONN-STATE-SF#p1, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The model’s weak margin between benign (0.4699) and flood (0.4389) predictions suggests conflicting signals, and further investigation is needed to confirm whether the traffic aligns with a flood mechanism (e.g., SYN floods, UDP floods) or is benign (E02.prediction, E03.explanation).

## Uncertainty

Conflicting evidence exists: the connection state and port align with benignity, but the packet rate and low payload distribution strongly resemble flood-like behavior. Missing evidence includes confirmation of server responses (e.g., SYN-ACK, HTTP responses) and whether the traffic targets a specific service (e.g., DNS, web). The decision is uncertain due to the weak model margin and incomplete context (E01.src_pkt_rate, E01.src_bytes, E01.dst_bytes).

## Limitations

1. Insufficient HTTP or service-specific interactions to confirm attack mechanism (e.g., SYN floods vs. non-HTTP floods).
2. Lack of responder-side packet/byte data for full traffic analysis.

## Recommended response

Further investigation required: validate if the traffic involves a server response (e.g., SYN-ACK, HTTP status codes) and confirm the target service. If no reply is detected, the traffic may be a **Direct Network Flood (T1498.001)** targeting a non-HTTP endpoint. Otherwise, reassess with additional context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T001655-a957a1-T01` | observation | {"record_id": "C096138", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "DaTFfA", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001655-a957a1-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261215T001655-a957a1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.0814, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 2.7, "position": "below benign 5th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261215T001655-a957a1-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.5, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.9, "position": "below benign 5th percentile"} |
| E01.is_GET_mthd | `INV-20261215T001655-a957a1-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261215T001655-a957a1-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261215T001655-a957a1-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T001655-a957a1-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_bytes | `INV-20261215T001655-a957a1-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 11.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T001655-a957a1-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established and terminated) is common in benign flows but also aligns with flood-like traffic" (K_knowledge, C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11727 prompt + 1339 completion tokens, 31.52 s total (0.446 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.