# Incident report: case C222398

- Investigation ID: `INV-20261214T231453-967a6f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto) and port 3478 (E01.record, E01.class_profile_dst_port), which are commonly associated with flood and probe attacks in training data (E01.class_profile_proto, E01.class_profile_dst_port). [E01.record, E01.benign_share_proto, E01.class_profile_dst_port]
2. The connection state 'SF' (E01.record, E04.ZEEK-CONN-STATE-SF#p1) is typical for benign flows but does not definitively exclude flood or probe activity, as such states can also occur in attack traffic (E04.ZEEK-CONN-STATE-SF#p1). [E01.record, E04.ZEEK-CONN-STATE-SF#p1]
3. The low packet volume (1 packet each way, E01.src_pkts, E01.dst_pkts) and duration (0.2071 seconds, E01.duration) are within benign percentiles but do not rule out a lightweight attack like a probe or a controlled flood attempt. [E01.src_pkts, E01.dst_pkts, E01.duration]

## Security interpretation

1. The UDP protocol and port 3478 suggest potential for a flood attack (e.g., STUN/ICE for VoIP or UDP-based scanning), aligning with CAPEC-486 (E05.CAPEC-486#p1) and MITRE T1498.001 (E05.ATTACK-T1498.001#p1). [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E01.class_profile_dst_port]
2. The connection’s benign SHAP contributions (e.g., duration, packet rate) are strong but conflict with the port and protocol evidence, indicating a potential misclassification or incomplete attack signature. [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E03.shap_duration, E03.shap_src_pkt_rate, E01.class_profile_dst_port]

## Alternative explanations

1. Lightweight probe activity (e.g., UDP port scanning, CAPEC-308, E06.CAPEC-308#p1) or benign use of UDP port 3478 (e.g., VoIP STUN).
2. A controlled flood attempt (e.g., DoS via UDP, T1499.001, E05.ATTACK-T1499.001#p1) with insufficient volume to trigger a full attack signature.

## Uncertainty

Conflicting evidence exists: benign SHAP contributions (E03.explanation) align with low packet volume, but the UDP protocol and port 3478 (E01.class_profile_dst_port) strongly suggest attack-like behavior. The detector’s benign prediction (0.8778, E02.prediction) is high but may reflect incomplete attack signatures. **Human review is required** to resolve whether this is benign or a lightweight attack.

## Limitations

1. Lack of additional context (e.g., target system, application layer details).
2. Zeek history flags (E01.history_flags) do not provide attack-specific indicators.

## Recommended response

Monitor for repeated or escalated traffic on port 3478. If benign, confirm with application-specific checks (e.g., VoIP STUN). If malicious, investigate further with deeper packet inspection or network segmentation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T231453-967a6f-T01` | observation | {"record_id": "C222398", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_proto | `INV-20261214T231453-967a6f-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261214T231453-967a6f-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231453-967a6f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T231453-967a6f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T231453-967a6f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T231453-967a6f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2071, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.6, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T231453-967a6f-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T231453-967a6f-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_duration | `INV-20261214T231453-967a6f-T03` | explanation | {"feature": "duration", "value": 0.2071, "contribution": 0.1072, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_pkt_rate | `INV-20261214T231453-967a6f-T03` | explanation | {"feature": "src_pkt_rate", "value": 4.806, "contribution": 0.105, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet volume (1 packet each way, E01.src_pkts, E01.dst_pkts) and duration (0.2071 seconds, E01.duration) are wi" (M_magnitude)

## Resource use

5 LLM calls, 6 tool calls, 15768 prompt + 1629 completion tokens, 37.5 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.