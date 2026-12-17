# Incident report: case C213396

- Investigation ID: `INV-20261214T104308-1de233` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection is a single UDP packet exchange (src_pkts=1, dst_pkts=1) on port 3478 (E01.dst_port), a common VoIP/STUN port, with benign percentile values for duration and packet counts (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.dst_pkts]
2. The traffic is consistent with benign UDP activity (proto= [E01.record, E01.benign_share_proto]
3. The low packet rate (src_pkt_rate=3.478 packets/sec) and minimal payload bytes (src_bytes=40, dst_bytes=32) suggest a non-flooding behavior, though the single-packet exchange does not rule out probing (E01.src_pkt_rate, E01.src_bytes, E01.dst_bytes). [E01.src_pkt_rate, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic could plausibly represent a benign VoIP/STUN query, but the lack of repeated packets or high-volume activity makes a direct flood attack unlikely (E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate). [E04.CAPEC-486#p1, E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate]
2. The connection state 'SF' (single flow) and absence of HTTP indicators (E01.http_trans_depth, E01.is_GET_mthd) reduce probe likelihood, though port 3478’s historical association with probes (E01.class_profile_dst_port) remains a minor factor. [E05.CAPEC-300#p1, E05.CAPEC-308#p1, E01.class_profile_dst_port, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. Benign VoIP/STUN query (E01.dst_port=3478, E01.benign_share_proto)
2. Low-volume probe attempt (E01.src_pkt_rate, E01.class_profile_dst_port)

## Uncertainty

The assessment conflicts between benign probability (0.6006) and potential probe/flood mechanisms (E02.score_benign, E02.score_bruteforce, E02.score_flood). Missing evidence includes ICMP responses (E05.CAPEC-308#p2), repeated packets, or high-volume traffic patterns. **No definitive attack indicators exist**, and human review is recommended for resolution.

## Limitations

1. UNAVAILABLE REQUIRED EVIDENCE: explain_prediction (tool unavailable)

## Recommended response

Monitor for repeated or high-volume UDP traffic on port 3478; if no further activity occurs, classify as benign. If additional packets or anomalies emerge, re-evaluate with full evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T104308-1de233-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2865, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 50.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T104308-1de233-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T104308-1de233-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T104308-1de233-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T104308-1de233-T01` | observation | {"record_id": "C213396", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T104308-1de233-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.src_pkt_rate | `INV-20261214T104308-1de233-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3.478, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T104308-1de233-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 40, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T104308-1de233-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 32, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 21.5, "position": "within benign 5-95% range"} |
| E04.CAPEC-486#p1 | `INV-20261214T104308-1de233-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.CAPEC-300#p1 | `INV-20261214T104308-1de233-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.CAPEC-308#p1 | `INV-20261214T104308-1de233-T05` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E01.class_profile_dst_port | `INV-20261214T104308-1de233-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.http_trans_depth | `INV-20261214T104308-1de233-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T104308-1de233-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection is a single UDP packet exchange (src_pkts=1, dst_pkts=1) on port 3478 (E01.dst_port), a common VoIP/STUN " (N_numbers)
  - Unsupported: "The low packet rate (src_pkt_rate=3.478 packets/sec) and minimal payload bytes (src_bytes=40, dst_bytes=32) suggest a no" (M_magnitude)
  - Unsupported: "The observed traffic could plausibly represent a benign VoIP/STUN query, but the lack of repeated packets or high-volume" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 23874 prompt + 1838 completion tokens, 42.42 s total (0.155 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.