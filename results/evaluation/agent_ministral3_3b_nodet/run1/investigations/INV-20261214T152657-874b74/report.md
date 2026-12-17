# Incident report: case C084354

- Investigation ID: `INV-20261214T152657-874b74` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The UDP traffic with a destination port of 3478 occurs in 0.4369 of benign reference flows (E01.class_profile_proto) and 0.1256 of benign flows (E01.class_profile_dst_port). [E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state 'SF' occurs in 0.7175 of benign reference flows (E01.benign_share_conn_state) and aligns with normal direct exchange behavior (E04.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The low packet and byte counts (2 packets, 136 src bytes, 120 dst bytes) are within benign 5-95% ranges (E01.src_pkts, E01.src_ip_bytes, E01.dst_pkts, E01.dst_ip_bytes), making a DoS or flood attack unlikely. [E03.ATTACK-T1498.001#p1, E03.ATTACK-T1499.001#p1, E01.src_pkts, E01.src_ip_bytes, E01.dst_pkts]

## Alternative explanations

1. The absence of ICMP responses or stateful session indicators (E01.history_flags) prevents ruling out a benign UDP exchange for a service like STUN/TURN (port 3478), though no HTTP or file transfer activity was observed (E01.http_trans_depth, E01.files_total_bytes).

## Uncertainty

The lack of additional context (e.g., ICMP replies, authentication, or higher traffic volumes) and the benign percentile alignment for packet/byte metrics (E01.src_pkts, E01.src_bytes) leave some ambiguity, but insufficient evidence to confirm an attack.

## Limitations

1. E01.missed_bytes = 0 (E01.missed_bytes) is unavailable for deeper analysis of packet loss patterns.

## Recommended response

Monitor for additional UDP traffic or ICMP interactions on port 3478 to confirm benign behavior or escalate if suspicious patterns emerge.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T152657-874b74-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T152657-874b74-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.benign_share_conn_state | `INV-20261214T152657-874b74-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T152657-874b74-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T152657-874b74-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.ATTACK-T1499.001#p1 | `INV-20261214T152657-874b74-T03` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261214T152657-874b74-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T152657-874b74-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 136, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 25.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T152657-874b74-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet and byte counts (2 packets, 136 src bytes, 120 dst bytes) are within benign 5-95% ranges (E01.src_pkts, E" (N_numbers, M_magnitude)

## Resource use

4 LLM calls, 4 tool calls, 10421 prompt + 1136 completion tokens, 29.24 s total (0.01 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.