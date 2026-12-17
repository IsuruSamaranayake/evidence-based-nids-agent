# Incident report: case C093900

- Investigation ID: `INV-20261214T221356-b58d90` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP, which is commonly associated with flooding attacks but also benign protocols like VoIP (e.g., port 3478). [E01.class_profile_proto, E01.class_profile_dst_port]
2. The connection state 'SF' indicates a normal, established, and terminated connection, which is typical for both benign and attack traffic depending on context. [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The packet rate (4.795 packets per second) and duration (0.2076 seconds) are high relative to benign expectations but insufficient to definitively classify as a flood given the low packet counts (1 each side). [E01.src_pkt_rate, E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The traffic could be indicative of a flood attack if sustained or repeated, but the single, brief burst of low-volume UDP traffic aligns more closely with benign VoIP communication. [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration, E01.src_pkts]
2. The SHAP analysis highlights `src_pkt_rate` and `duration` as strong predictors of flood, but the actual traffic volume and pattern are inconsistent with typical flood characteristics. [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E03.shap_src_pkt_rate, E03.shap_duration, E01.src_pkt_rate]

## Alternative explanations

1. Benign VoIP communication (e.g., UDP-based signaling over port 3478) or a legitimate but low-volume network interaction.
2. A misclassified benign event where the detector misattributed a single, high-rate UDP connection to a flood due to feature weighting (e.g., `src_pkt_rate` dominance).

## Uncertainty

Conflicting evidence exists: while the detector predicts flood due to high packet rate and UDP, the actual traffic volume and pattern (1 packet each side, low payload bytes) are inconsistent with typical flood characteristics. Missing evidence includes repeated or sustained traffic patterns, which would strengthen the flood hypothesis. The assessment is **moderately uncertain** due to reliance on a single, brief connection and the detector’s reliance on high-rate features that may not reflect real-world attack volume.

## Limitations

1. Lack of repeated or sustained traffic patterns to confirm flood behavior.
2. Single connection duration and packet counts may not capture broader attack context.

## Recommended response

Monitor for repeated or prolonged UDP traffic on port 3478. If additional connections with similar patterns emerge, reassess with updated evidence. Consider manual inspection of related traffic for further context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T221356-b58d90-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T221356-b58d90-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.benign_share_conn_state | `INV-20261214T221356-b58d90-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T221356-b58d90-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T221356-b58d90-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 4.795, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 41.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T221356-b58d90-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2076, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T221356-b58d90-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T221356-b58d90-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-486#p1 | `INV-20261214T221356-b58d90-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T221356-b58d90-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_src_pkt_rate | `INV-20261214T221356-b58d90-T03` | explanation | {"feature": "src_pkt_rate", "value": 4.795, "contribution": 0.1103, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T221356-b58d90-T03` | explanation | {"feature": "duration", "value": 0.2076, "contribution": 0.1002, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15184 prompt + 1329 completion tokens, 33.91 s total (0.476 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.