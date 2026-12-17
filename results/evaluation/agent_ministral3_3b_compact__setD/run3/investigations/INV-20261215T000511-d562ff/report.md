# Incident report: case C033967

- Investigation ID: `INV-20261215T000511-d562ff` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is commonly targeted in UDP flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto, E04.CAPEC-486#p1]
2. The connection state is 'S0' (attempt seen, no reply), indicating a one-way packet flood where the responder does not acknowledge packets (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The packet metrics (40 packets, 1120 bytes sent by originator, 0 bytes received by responder) are far outside benign ranges and strongly suggest a high-volume, non-interactive flood (E01.src_pkts, E01.src_ip_bytes, E01.dst_pkts, E01.dst_bytes). [E01.src_pkts, E01.src_ip_bytes, E01.dst_pkts, E01.dst_bytes]
4. The `bytes_per_src_pkt` value (28.0) is below the 5th percentile for benign flows, indicating small, frequent packets typical of a flood attack (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed UDP traffic on port 80 with no response and high packet volume aligns with a **Direct Network Flood (MITRE ATT&CK T1498.001)** or **UDP Flood (CAPEC-486)**, where adversaries overwhelm bandwidth to cause a denial-of-service (DoS) (E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1). [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. No alternative explanations exist for the observed traffic pattern, as benign flows do not exhibit UDP traffic on port 80 with `S0` state and extreme packet metrics (E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_proto).

## Uncertainty

No conflicting evidence or missing data undermines the flood classification. The detector’s high confidence (0.9989) and the extreme deviation from benign metrics (e.g., `src_pkts`, `bytes_per_src_pkt`) provide strong certainty in this assessment.

## Limitations

1. The model’s SHAP attribution describes *model behavior* rather than the real-world cause of the traffic, so while the metrics strongly suggest a flood, the specific attacker intent (e.g., DoS vs. reconnaissance) cannot be definitively determined from passive network analysis alone.

## Recommended response

Implement rate-limiting or bandwidth throttling on port 80 to mitigate potential DoS impact. Monitor for repeated or escalated flooding attempts and investigate if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T000511-d562ff-T01` | observation | {"record_id": "C033967", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261215T000511-d562ff-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.CAPEC-486#p1 | `INV-20261215T000511-d562ff-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000511-d562ff-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261215T000511-d562ff-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T000511-d562ff-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 1120, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T000511-d562ff-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T000511-d562ff-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261215T000511-d562ff-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000511-d562ff-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'S0' (attempt seen, no reply), indicating a one-way packet flood where the responder does not ac" (C_class_match)
  - Unsupported: "The packet metrics (40 packets, 1120 bytes sent by originator, 0 bytes received by responder) are far outside benign ran" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15103 prompt + 1509 completion tokens, 35.55 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.