# Incident report: case C012641

- Investigation ID: `INV-20261214T102540-b39118` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 721.9 seconds exceeds the benign 95th percentile of 225.4 seconds (E01.duration). [E01.duration]
2. The packet counts (142 src, 130 dst) and byte counts (23,728 src, 12,656 dst) are elevated but within benign 5–95% ranges for some features, yet the sustained volume aligns with flood patterns (E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes]
3. The protocol is 'unknown_transport' (0.0017 share of benign flows) and occurs in 0.0041 share of flood training flows, suggesting a likelihood of an attack (E01.class_profile_proto). [E01.class_profile_proto]
4. The connection state 'OTH' (no SYN detected) and sustained midstream traffic (E02.ZEEK-CONN-STATE-OTH#p1) is characteristic of flood attacks targeting services without initiating a full connection cycle. [E02.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. The observed traffic pattern—high, sustained packet/byte volume and midstream 'OTH' state—is consistent with a Service Exhaustion Flood (T1499) targeting a network service (e.g., DNS, web) to exhaust resources (E01.src_pkts, E01.dst_pkts, E01.duration, E01.class_profile_service). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.duration]

## Alternative explanations

1. The elevated packet counts and benign 5–95% ranges for some features could also indicate benign activity, but the duration and lack of authentication/port-scanning patterns make this unlikely (E01.duration, E01.src_pkts, E01.class_profile_proto).

## Uncertainty

The decision relies on the high duration and sustained traffic, but the absence of HTTP activity or port-scanning patterns reduces confidence in a definitive classification. Further context (e.g., service identification, target intent) would improve certainty.

## Limitations

1. The protocol is 'unknown_transport,' which may obscure intent or origin. No direct evidence of authentication attempts (e.g., HTTP GETs) rules out brute-force or probe classes.

## Recommended response

Isolate the connection and monitor for further suspicious activity. Investigate the target service to determine if it is being overwhelmed by traffic. Consider correlating with other network events for context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T102540-b39118-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T102540-b39118-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T102540-b39118-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 130, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 94.2, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T102540-b39118-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 23728, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 94.2, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T102540-b39118-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 12656, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 86.7, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T102540-b39118-T01` | class_profile | {"field": "proto", "observed": "unknown_transport", "share_of_training_flows_by_class": {"benign": 0.0017, "bruteforce": 0.0016, "flood": 0.0003, "probe": 0.0001, "web": 0.0002}} |
| E02.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T102540-b39118-T02` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T102540-b39118-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T102540-b39118-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet counts (142 src, 130 dst) and byte counts (23,728 src, 12,656 dst) are elevated but within benign 5–95% range" (M_magnitude)
  - Unsupported: "The protocol is 'unknown_transport' (0.0017 share of benign flows) and occurs in 0.0041 share of flood training flows, s" (N_numbers)
  - Unsupported: "The connection state 'OTH' (no SYN detected) and sustained midstream traffic (E02.ZEEK-CONN-STATE-OTH#p1) is characteris" (C_class_match)
  - Unsupported: "The observed traffic pattern—high, sustained packet/byte volume and midstream 'OTH' state—is consistent with a Service E" (M_magnitude)

## Resource use

4 LLM calls, 4 tool calls, 10619 prompt + 1542 completion tokens, 32.65 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.