# Incident report: case C123721

- Investigation ID: `INV-20261214T213215-80dc1d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 142.6 seconds exceeds the benign 5-95% range of [0.000422, 225.4] seconds, suggesting prolonged activity. [E01.duration]
2. The connection state 'OTH' indicates midstream traffic with no SYN packet detected, aligning with partial or non-terminated connections. [E01.record, E05.ZEEK-CONN-STATE-OTH#p1]
3. The packet rate of 0.3085 packets per second is within the benign 5-95% range but falls below the median of 11.45 packets per second, yet remains elevated relative to typical benign interactions. [E01.src_pkt_rate]
4. The absence of HTTP methods or status codes (no `is_GET_mthd`, `http_status_error`, or `files_total_bytes` set) contrasts with common benign web interactions. [E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The traffic resembles a potential flood attack due to sustained packet volume and duration, but lacks definitive server responses (e.g., SYN-ACK or acknowledgments). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The connection state 'OTH' and missing server interactions suggest this could be a benign long-lived connection (e.g., streaming) rather than a complete flood attempt. [E05.ZEEK-CONN-STATE-OTH#p1, E01.record, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The connection may represent a benign long-lived session (e.g., a streaming or persistent connection) rather than an attack, given the absence of server replies and the benign percentile for packet volume.
2. The detector’s prediction of 'flood' is influenced by packet volume and duration alone, but the lack of expected server interactions (e.g., `hist_resp_a`, `hist_resp_d`) weakens the attack classification.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the traffic volume and duration align with flood-like characteristics, the absence of server responses and connection state 'OTH' suggest a partial or benign interaction. Further investigation is required to confirm if this is a legitimate long-lived connection or a fragment of an attack.

## Limitations

1. Lack of HTTP or authentication activity (no `is_GET_mthd`, `http_status_error`, or file transfers) reduces confidence in an attack classification.
2. The detector’s prediction relies on statistical features (e.g., duration, packet rate) without considering the context of server responses or connection termination.

## Recommended response

Monitor the connection for additional traffic patterns or server interactions. If the connection remains in state 'OTH' or continues without server replies, further investigation may be warranted to determine if it is benign or part of an incomplete attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 142.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.3, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T213215-80dc1d-T01` | observation | {"record_id": "C123721", "proto": "tcp", "service": "-", "conn_state": "OTH", "history": "DTadtATFtR", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T213215-80dc1d-T05` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.src_pkt_rate | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.3085, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 16.6, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T213215-80dc1d-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T213215-80dc1d-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkts | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T213215-80dc1d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 50, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate of 0.3085 packets per second is within the benign 5-95% range but falls below the median of 11.45 packet" (M_magnitude)
  - Unsupported: "The connection state 'OTH' and missing server interactions suggest this could be a benign long-lived connection (e.g., s" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15282 prompt + 1329 completion tokens, 34.04 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.