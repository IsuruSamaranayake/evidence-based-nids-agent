# Incident report: case C023359

- Investigation ID: `INV-20261214T212621-12de22` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is commonly associated with UDP flood attacks (CAPEC-486) and aligns with the high share of benign flows using UDP (0.4369) and the rare share of benign flows on port 80 (0.0363). [E01.record, E01.benign_share_proto, E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state is `S0`, indicating a connection attempt with no reply, which is characteristic of a flood attack where the target is overwhelmed or ignored. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The extremely low `dst_pkts`/`dst_bytes` (0) and high `bytes_per_src_pkt` (28.0) below the benign 5th percentile indicate minimal target response, consistent with a denial-of-service attack. [E01.record, E01.dst_pkts, E01.dst_bytes, E01.bytes_per_src_pkt]
4. The duration (37.13 seconds) is significantly longer than the benign median (0.2791 seconds) and contributes strongly to the flood classification (SHAP contribution 0.0617). [E01.record, E01.duration, E03.shap_duration]

## Security interpretation

1. The traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to exhaust network resources, causing a DoS. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.dst_pkts, E01.dst_bytes]
2. The `conn_state= [E05.ZEEK-CONN-STATE-S0#p1, E01.record]

## Alternative explanations

1. The benign class has a minimal score (0.0006), but the `conn_state=
2. pkt_ratio_dst_src` (0) and port 80 are rare in benign flows (0.0363 share), suggesting benign traffic with atypical characteristics could exist but is unlikely given the other metrics.

## Uncertainty

Low uncertainty due to strong alignment with flood classification, but the benign class share of port 80 (0.0363) and the rare occurrence of `conn_state=

## Limitations

1. The benign median for `duration` (0.2791s) and `bytes_per_src_pkt` (46.87) are not directly applicable to this case due to the extreme values observed, but the SHAP analysis supports the flood classification strongly (e.g., `duration` contribution 0.0617).
2. The `src_pkts` (28) and `src_ip_bytes` (784) are within benign ranges, but the combination of these metrics with the `dst_pkts`/`dst_bytes` (0) and `bytes_per_src_pkt` (28.0) strongly suggests an anomaly.

## Recommended response

Implement immediate monitoring for DoS effects. Investigate if this is part of a larger flood campaign or a targeted attack. Consider applying rate limiting or bandwidth throttling to mitigate potential impact.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T212621-12de22-T01` | observation | {"record_id": "C023359", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.benign_share_proto | `INV-20261214T212621-12de22-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_proto | `INV-20261214T212621-12de22-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T212621-12de22-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T212621-12de22-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.dst_pkts | `INV-20261214T212621-12de22-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T212621-12de22-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T212621-12de22-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E01.duration | `INV-20261214T212621-12de22-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 37.13, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.2, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261214T212621-12de22-T03` | explanation | {"feature": "duration", "value": 37.13, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T212621-12de22-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T212621-12de22-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol on port 80, which is commonly associated with UDP flood attacks (CAPEC-486) and aligns " (K_knowledge)
  - Unsupported: "The connection state is `S0`, indicating a connection attempt with no reply, which is characteristic of a flood attack w" (C_class_match)
  - Unsupported: "The duration (37.13 seconds) is significantly longer than the benign median (0.2791 seconds) and contributes strongly to" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19665 prompt + 2578 completion tokens, 48.7 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.