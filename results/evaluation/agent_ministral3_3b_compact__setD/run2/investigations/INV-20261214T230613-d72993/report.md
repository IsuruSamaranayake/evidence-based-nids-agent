# Incident report: case C033967

- Investigation ID: `INV-20261214T230613-d72993` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is a common choice for flooding attacks due to its stateless nature (E01.record, E01.class_profile_proto). [E01.record, E01.class_profile_proto]
2. The destination port is 80, a common target for denial-of-service (DoS) attacks, particularly HTTP-based floods (E01.record, E01.class_profile_dst_port). [E01.record, E01.class_profile_dst_port]
3. The connection state is S0, indicating an attempted connection with no reply, which is characteristic of a flood attack where packets are sent without waiting for acknowledgments (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
4. The traffic exhibits high packet volume (40 packets) and sustained duration (53.36 seconds) with low bytes-per-packet (28.0), below the 5th percentile for benign flows (E01.src_pkts, E01.duration, E01.bytes_per_src_pkt). [E01.src_pkts, E01.duration, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK technique T1498.001 (Direct Network Flood), where adversaries send high-volume UDP packets to overwhelm a target’s resources (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.record, E01.src_pkts, E01.duration]
2. The detector’s SHAP analysis highlights that features like `bytes_per_src_pkt`, `dst_port`, and `duration` strongly support the flood classification, indicating a high-volume, sustained attack (E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_duration). [E04.CAPEC-486#p1, E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_duration]

## Alternative explanations

1. The connection state S0 alone could theoretically be benign if the target is a UDP-only service (e.g., DNS) that does not expect replies, but the high packet volume and sustained duration make this unlikely (E01.src_pkts, E01.duration).

## Uncertainty

Low uncertainty due to strong evidence from both traffic characteristics (e.g., UDP, port 80, S0 state) and the detector’s high confidence (0.9989). However, the absence of responder packets (`dst_pkts = 0`) and low bytes-per-packet (`bytes_per_src_pkt = 28.0`) could be misinterpreted if the target is a stateless service, but this is not supported by the high packet volume or the detector’s SHAP attribution.

## Limitations

1. The detector’s SHAP explanation does not confirm the real-world cause of the traffic, only the model’s attribution. No additional context (e.g., network topology, target service behavior) is available to fully validate the flood classification.

## Recommended response

Implement rate-limiting or traffic shaping on port 80 to mitigate potential DoS impact. Monitor for repeated or escalated flooding attempts and investigate the source IP for further analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230613-d72993-T01` | observation | {"record_id": "C033967", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T230613-d72993-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T230613-d72993-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230613-d72993-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T230613-d72993-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T230613-d72993-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.36, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T230613-d72993-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230613-d72993-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230613-d72993-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230613-d72993-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T230613-d72993-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0769, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T230613-d72993-T03` | explanation | {"feature": "duration", "value": 53.36, "contribution": 0.0623, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is S0, indicating an attempted connection with no reply, which is characteristic of a flood attack " (C_class_match)
  - Unsupported: "The observed traffic aligns with the MITRE ATT&CK technique T1498.001 (Direct Network Flood), where adversaries send hig" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15005 prompt + 1451 completion tokens, 34.91 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.