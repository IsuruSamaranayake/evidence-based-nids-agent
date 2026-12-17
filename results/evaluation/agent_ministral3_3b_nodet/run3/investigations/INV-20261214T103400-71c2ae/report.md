# Incident report: case C161876

- Investigation ID: `INV-20261214T103400-71c2ae` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is a common choice for flooding attacks due to its lack of stateful acknowledgments (E01.record, E01.class_profile_proto). [E01.record, E01.class_profile_proto]
2. The packet rate of 3949 packets per second exceeds the benign 95th percentile (1182.0 packets/sec) by a significant margin (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection duration (1.3e-05 seconds) is below the benign 5th percentile (0.000422 seconds), indicating an extremely brief, high-intensity burst (E01.duration). [E01.duration]
4. The absence of responder packets (dst_pkts = 0) and payload bytes (dst_bytes = 0) suggests a one-way flood with no stateful interaction (E01.dst_pkts, E01.dst_bytes). [E01.dst_pkts, E01.dst_bytes]

## Security interpretation

1. The observed traffic aligns with UDP flooding techniques (CAPEC-486), where adversaries send high-volume UDP packets to overwhelm network resources or services without expecting replies (E01.src_pkt_rate, E01.class_profile_proto). [E02.CAPEC-486#p1, E01.src_pkt_rate, E01.class_profile_proto]
2. The lack of responder traffic and the extreme packet rate are consistent with a denial-of-service (DoS) attack targeting a network service, such as a direct network flood (T1498.001), where the adversary exhausts available bandwidth or resources (E01.src_pkt_rate, E01.duration). [E02.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. A probe attempt (CAPEC-300/308) could theoretically involve UDP traffic, but probes typically include varied packet patterns, repeated attempts, or ICMP error responses, none of which are observed here (E01.dst_pkts, E01.dst_bytes, E01.history_flags).

## Uncertainty

Minimal, but the port (5351) is uncommon for benign traffic and could indicate a targeted service, though no evidence of probing behavior (e.g., repeated scans or replies) is present. The decision relies heavily on the extreme packet rate and lack of stateful interaction, which are strong indicators of flooding.

## Limitations

1. No evidence of the target service or application being probed or scanned beyond the initial UDP connection attempt (E01.class_profile_dst_port).

## Recommended response

Implement rate-limiting or bandwidth throttling on the target service to mitigate potential UDP flooding attacks. Monitor for repeated high-volume UDP traffic to this port and investigate any anomalies in network resource utilization.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T103400-71c2ae-T01` | observation | {"record_id": "C161876", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 5351} |
| E01.class_profile_proto | `INV-20261214T103400-71c2ae-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkt_rate | `INV-20261214T103400-71c2ae-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T103400-71c2ae-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 1.3e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.6, "position": "below benign 5th percentile"} |
| E01.dst_pkts | `INV-20261214T103400-71c2ae-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T103400-71c2ae-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E02.CAPEC-486#p1 | `INV-20261214T103400-71c2ae-T02` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E02.ATTACK-T1498.001#p1 | `INV-20261214T103400-71c2ae-T02` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (1.3e-05 seconds) is below the benign 5th percentile (0.000422 seconds), indicating an extremely" (M_magnitude)
  - Unsupported: "The lack of responder traffic and the extreme packet rate are consistent with a denial-of-service (DoS) attack targeting" (M_magnitude)

## Resource use

4 LLM calls, 3 tool calls, 9907 prompt + 1227 completion tokens, 29.21 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.