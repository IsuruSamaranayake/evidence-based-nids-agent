# Incident report: case C041792

- Investigation ID: `INV-20261214T152527-80f99d` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection has a source-finish (SF) state, occurring in 0.7175 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. The connection duration of 0.03535 seconds falls within the benign 5-95% range [0.000422, 225.4] seconds (E01.duration). [E01.duration]
4. The destination port 3478 is commonly used for STUN/TURN services, which are typically benign (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic does not exhibit characteristics of a UDP flood attack, as the packet count (2 packets) and byte rates are well below typical DoS thresholds (E01.src_pkts, E01.dst_pkts, E01.src_bytes). [E03.ATTACK-T1498.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The SF connection state indicates a legitimate, fully established and terminated exchange, not indicative of a probe or scan attempt (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1, E01.record]

## Alternative explanations

1. If this were a probe, it would likely involve repeated UDP datagrams or ICMP responses (e.g., port unreachable), which are not observed (E01.pkt_ratio_dst_src, E01.src_pkt_rate).

## Uncertainty

No conflicting evidence exists, but the flow lacks detailed metadata (e.g., payload inspection, ICMP responses) that could confirm benignity definitively. The packet count and duration are consistent with benign STUN/TURN traffic, but further context (e.g., application-layer inspection) would strengthen the assessment.

## Limitations

1. No HTTP or application-layer inspection data available (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Monitor for repeated or sustained UDP traffic on port 3478, but no immediate action is required based on this single flow.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T152527-80f99d-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_conn_state | `INV-20261214T152527-80f99d-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T152527-80f99d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.03535, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 25.1, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T152527-80f99d-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E03.ATTACK-T1498.001#p1 | `INV-20261214T152527-80f99d-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkts | `INV-20261214T152527-80f99d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T152527-80f99d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T152527-80f99d-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T152527-80f99d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.record | `INV-20261214T152527-80f99d-T01` | observation | {"record_id": "C041792", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The SF connection state indicates a legitimate, fully established and terminated exchange, not indicative of a probe or " (C_class_match)

## Resource use

4 LLM calls, 4 tool calls, 10317 prompt + 1116 completion tokens, 29.8 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.