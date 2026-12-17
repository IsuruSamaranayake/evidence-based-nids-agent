# Incident report: case C096842

- Investigation ID: `INV-20261214T094947-7693de` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto) and aligns with common benign services like VoIP or 5G signaling on port 3478 (E01.class_profile_dst_port). [E01.benign_share_proto, E01.class_profile_dst_port]
2. The connection state 'SF' (established and terminated) is present in 0.7175 of benign reference flows (E01.benign_share_conn_state) and is consistent with normal, non-attack traffic (E04.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
3. The packet and byte metrics (2 packets, 80 src_bytes, 64 dst_bytes) fall within benign percentiles (E01.src_pkts, E01.src_bytes, E01.dst_bytes) and do not indicate sustained high-volume activity typical of flooding attacks. [E01.src_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The low packet rate (17.35 pps) and benign protocol/port usage (UDP on port 3478) suggest this is a legitimate signaling flow rather than a flood attack, which would require higher traffic volumes (E01.src_pkt_rate, E01.class_profile_proto). [E05.CAPEC-486#p1, E05.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. If this were a flood, one would expect significantly higher packet volumes (e.g., >100 pps) or repeated connection attempts, neither of which is observed here (E01.src_pkt_rate, E01.duration).

## Uncertainty

No conflicting evidence exists, but the detector’s SHAP explanation (E03.explanation) highlights benign features like low packet rates and connection state 'SF', reinforcing confidence in the benign classification. The case lacks attributes typical of flooding (e.g., sustained high traffic), but no definitive attack indicators are present either.

## Limitations

1. No additional context on the application using port 3478 (e.g., VoIP, IoT device), which could influence interpretation.

## Recommended response

Monitor the connection for unusual patterns or escalate if additional benign traffic is observed in the same context (e.g., VoIP signaling).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T094947-7693de-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.class_profile_dst_port | `INV-20261214T094947-7693de-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.benign_share_conn_state | `INV-20261214T094947-7693de-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094947-7693de-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T094947-7693de-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T094947-7693de-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T094947-7693de-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T094947-7693de-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T094947-7693de-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261214T094947-7693de-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 17.35, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 53.7, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T094947-7693de-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which occurs in 0.4369 of benign reference flows (E01.benign_share_proto) and aligns w" (N_numbers)
  - Unsupported: "The packet and byte metrics (2 packets, 80 src_bytes, 64 dst_bytes) fall within benign percentiles (E01.src_pkts, E01.sr" (M_magnitude)
  - Unsupported: "The low packet rate (17.35 pps) and benign protocol/port usage (UDP on port 3478) suggest this is a legitimate signaling" (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 19707 prompt + 1252 completion tokens, 35.97 s total (0.661 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.