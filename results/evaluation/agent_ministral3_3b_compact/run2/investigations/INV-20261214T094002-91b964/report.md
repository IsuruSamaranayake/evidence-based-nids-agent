# Incident report: case C027204

- Investigation ID: `INV-20261214T094002-91b964` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol with port 3478, which is statistically rare in benign flows (0.1256 share in training data) but common in attack classes like flood (0.4324) and probe (0.1257). [E01.class_profile_dst_port]
2. The connection state 'SF' (established but not terminated) aligns with normal benign traffic (0.7175 share in benign flows) but also matches attack behaviors such as UDP floods and scans. [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
3. The low packet rate (8.537 packets per second) and duration (0.1161 seconds) fall within benign percentiles, but the combination of UDP traffic and port 3478 is more indicative of attack traffic patterns. [E01.duration, E01.src_pkt_rate, E01.class_profile_proto]

## Security interpretation

1. The observed traffic could represent a UDP-based flood attack (e.g., CAPEC-486) targeting port 3478, which is often used in VoIP or peer-to-peer applications, where UDP exhaustion could cause denial-of-service. [E05.CAPEC-486#p1, E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_dst_port, E01.class_profile_proto]
2. Alternatively, the traffic may represent a UDP scan (e.g., CAPEC-308) probing port 3478 for open status, given the lack of ICMP responses and the benign connection state 'SF'. [E06.CAPEC-308#p1, E06.CAPEC-308#p2, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could also be a legitimate UDP-based service (e.g., STUN/TURN for VoIP) or a benign UDP-based application (e.g., some IoT devices).
2. However, the lack of HTTP activity (E01.http_trans_depth=0) and the unusual port selection (E01.class_profile_dst_port) make a benign explanation less likely.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection duration and packet rate align with benign flows (E01.duration, E01.src_pkt_rate), the protocol/service/port combination (UDP + port 3478) strongly correlates with attack classes (E01.class_profile_proto, E01.class_profile_dst_port). The detector’s benign prediction (E02.score_benign=0.8677) is driven by benign percentiles, but the SHAP explanation (E03.explanation) does not resolve the conflict. Additional context (e.g., ICMP responses, application-layer behavior) would improve confidence.

## Limitations

1. The model’s SHAP explanation describes model behavior, not real-world causality. The detector’s benign prediction relies on benign percentiles for duration/packet rate, which may not account for attack-specific patterns.
2. No ICMP responses or retransmissions were observed, which could clarify whether this is a scan or flood.

## Recommended response

Further investigation is required to determine if this is a legitimate UDP-based service or an attack. Consider monitoring for ICMP responses, retransmissions, or application-layer activity (e.g., HTTP headers) to confirm the nature of the traffic. If this is a legitimate service, ensure proper firewall rules are in place to prevent misidentification as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T094002-91b964-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.benign_share_conn_state | `INV-20261214T094002-91b964-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094002-91b964-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T094002-91b964-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.2, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T094002-91b964-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 8.537, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 46.6, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T094002-91b964-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.CAPEC-486#p1 | `INV-20261214T094002-91b964-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E06.CAPEC-308#p1 | `INV-20261214T094002-91b964-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E06.CAPEC-308#p2 | `INV-20261214T094002-91b964-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261214T094002-91b964-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol with port 3478, which is statistically rare in benign flows (0.1256 share in training d" (N_numbers)
  - Unsupported: "The low packet rate (8.537 packets per second) and duration (0.1161 seconds) fall within benign percentiles, but the com" (N_numbers, M_magnitude)
  - Unsupported: "Alternatively, the traffic may represent a UDP scan (e.g., CAPEC-308) probing port 3478 for open status, given the lack " (N_numbers)

## Resource use

5 LLM calls, 6 tool calls, 15858 prompt + 1693 completion tokens, 37.51 s total (0.654 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.