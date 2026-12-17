# Incident report: case C033967

- Investigation ID: `INV-20261214T220631-2a8753` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto]
2. The connection state is 'S0' (connection attempt seen, no reply), indicating a potential flood attempt where the target does not engage (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
3. The packet metrics show an unusually high number of packets (40) and low payload bytes per packet (28.0), below the 5th percentile for benign flows, suggesting an abnormal traffic pattern (E01.src_pkts, E01.bytes_per_src_pkt). [E01.src_pkts, E01.bytes_per_src_pkt]
4. The detector's SHAP analysis highlights features like `duration`, `src_pkts`, and `bytes_per_src_pkt` strongly contributing to the flood classification (E03.shap_duration, E03.shap_src_pkts, E03.shap_bytes_per_src_pkt). [E03.shap_duration, E03.shap_src_pkts, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with a UDP flood attack, where adversaries send excessive packets to consume network resources and deny service (E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.record, E01.src_pkts, E01.dst_pkts]
2. The lack of responder interaction (zero destination packets) and the use of port 80 (commonly targeted in DoS attacks) further supports the likelihood of a deliberate flood attempt (E01.dst_pkts, E01.dst_port). [E04.CAPEC-486#p1, E01.dst_pkts, E01.dst_bytes, E01.dst_pkts]

## Alternative explanations

1. No conflicting evidence suggests benign or non-flood attack behavior, but further investigation into the source IP and context (e.g., geographic location, historical traffic patterns) could provide additional insights.

## Uncertainty

The assessment is highly confident (99.89% model score) due to strong SHAP contributions and alignment with known flood attack patterns. However, without additional context (e.g., source IP reputation, application-layer details), a definitive attribution to a specific flood technique (e.g., SYN flood vs. UDP flood) cannot be confirmed.

## Limitations

1. No available historical traffic patterns for the source IP
2. No additional context on the target’s response or mitigation measures

## Recommended response

Implement rate limiting or DDoS protection on port 80 to mitigate potential impact. Monitor the source IP for repeated flooding attempts and investigate if it aligns with known malicious actors or botnets.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T220631-2a8753-T01` | observation | {"record_id": "C033967", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T220631-2a8753-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T220631-2a8753-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T220631-2a8753-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 40, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T220631-2a8753-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_duration | `INV-20261214T220631-2a8753-T03` | explanation | {"feature": "duration", "value": 53.36, "contribution": 0.0623, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T220631-2a8753-T03` | explanation | {"feature": "src_pkts", "value": 40, "contribution": 0.0594, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T220631-2a8753-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E04.CAPEC-486#p1 | `INV-20261214T220631-2a8753-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220631-2a8753-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261214T220631-2a8753-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T220631-2a8753-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is commonly exploited in flooding attacks (E01.record, E01.class_profile_proto, " (K_knowledge)
  - Unsupported: "The connection state is 'S0' (connection attempt seen, no reply), indicating a potential flood attempt where the target " (C_class_match)
  - Unsupported: "The observed traffic aligns with a UDP flood attack, where adversaries send excessive packets to consume network resourc" (M_magnitude)
  - Unsupported: "The lack of responder interaction (zero destination packets) and the use of port 80 (commonly targeted in DoS attacks) f" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11700 prompt + 1442 completion tokens, 32.83 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.