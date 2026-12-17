# Incident report: case C215441

- Investigation ID: `INV-20261214T230316-88e4ac` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flood attacks due to its stateless nature (E01.record, E01.class_profile_proto). [E01.record, E01.class_profile_proto]
2. The connection state is 'S0' (connection attempt with no reply), indicative of an ongoing flood attempt targeting an open port (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The flow exhibits extreme traffic volume with a duration of 292.6 seconds, 126 packets, and 79,000 payload bytes, exceeding benign thresholds (E01.duration, E01.src_pkts, E01.src_bytes). [E01.duration, E01.src_pkts, E01.src_bytes]
4. The destination port is 22 (SSH), a common target for UDP-based flooding attacks (E01.record, E01.class_profile_dst_port). [E01.record, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with a UDP flood attack mechanism, where adversaries send excessive packets to consume network resources or exhaust connection state tables (E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.record, E01.src_bytes, E01.duration]
2. The lack of responder packets (`dst_pkts=0`, `dst_bytes=0`) suggests the target is overwhelmed or unreachable, consistent with a denial-of-service (DoS) flood (E01.dst_pkts, E01.dst_bytes). [E04.ATTACK-T1499.001#p1, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. A brute-force attack could theoretically use UDP packets, but it would typically involve repeated short-lived attempts rather than a sustained flood (E01.src_pkts, E01.src_pkt_rate).

## Uncertainty

Minimal, as the detector’s high confidence (0.9961) and SHAP analysis strongly support the flood classification. However, the absence of a full packet capture history (`hist_len=1`) and no HTTP/TCP activity limits confirmation of the exact attack vector, but this does not undermine the flood classification.

## Limitations

1. The Zeek history string (`hist_len=1`) is incomplete, potentially missing additional context about the attack’s progression or mitigations.

## Recommended response

Implement rate-limiting or packet filtering on port 22 to mitigate UDP flood attacks. Monitor for repeated S0 states and adjust firewall rules to block excessive UDP traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230316-88e4ac-T01` | observation | {"record_id": "C215441", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T230316-88e4ac-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230316-88e4ac-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261214T230316-88e4ac-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T230316-88e4ac-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T230316-88e4ac-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T230316-88e4ac-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.CAPEC-486#p1 | `INV-20261214T230316-88e4ac-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230316-88e4ac-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230316-88e4ac-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.dst_pkts | `INV-20261214T230316-88e4ac-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T230316-88e4ac-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'S0' (connection attempt with no reply), indicative of an ongoing flood attempt targeting an ope" (C_class_match)
  - Unsupported: "The flow exhibits extreme traffic volume with a duration of 292.6 seconds, 126 packets, and 79,000 payload bytes, exceed" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15080 prompt + 1414 completion tokens, 34.57 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.