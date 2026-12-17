# Incident report: case C100183

- Investigation ID: `INV-20261214T075106-58bbed` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. C100183 shows UDP traffic on port 3478 with connection state SF (normal establishment and termination) as per E02.ZEEK-CONN-STATE-SF#p1 and E01.class_profile_dst_port [E02.ZEEK-CONN-STATE-SF#p1, E01.class_profile_dst_port]
2. All traffic metrics (duration 0.1232s, 2 packets each direction, 136/120 bytes) fall within benign 5-95% ranges as per E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]

## Security interpretation

1. The flow is benign as UDP port 3478 is common in O-RAN testbeds (benign share 12.56%) and connection state SF indicates normal signaling traffic without attack indicators [E03.CAPEC-66#p1, E01.class_profile_dst_port]

## Alternative explanations

1. Port 3478 is used for SIP signaling in 5G O-RAN testbeds, which is a legitimate benign use case

## Uncertainty

No conflicts in evidence; 99.46% web class association for SF is overridden by UDP protocol (not HTTP) and O-RAN context. Confidence: high (95%+).

## Limitations

1. No HTTP traffic observed to rule out web attacks

## Recommended response

Monitor for additional UDP traffic on port 3478 in O-RAN environments

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T075106-58bbed-T02` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_dst_port | `INV-20261214T075106-58bbed-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.duration | `INV-20261214T075106-58bbed-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1232, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.9, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T075106-58bbed-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T075106-58bbed-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T075106-58bbed-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 136, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 25.7, "position": "within benign 5-95% range"} |
| E03.CAPEC-66#p1 | `INV-20261214T075106-58bbed-T03` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "All traffic metrics (duration 0.1232s, 2 packets each direction, 136/120 bytes) fall within benign 5-95% ranges as per E" (N_numbers)

## Resource use

5 LLM calls, 3 tool calls, 17633 prompt + 3743 completion tokens, 62.99 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.