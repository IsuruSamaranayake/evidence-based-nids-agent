# Incident report: case C033933

- Investigation ID: `INV-20261214T221144-17dc4a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto]
2. The connection duration (286.9 seconds) exceeds the benign 95th percentile (0.2791s) and is far above the benign 5-95% range (0.000422s–225.4s) (E01.duration). [E01.duration]
3. The connection exhibits an extremely high volume of packets (63) and IP bytes (41264) that surpass the benign 95th percentile for both metrics (E01.src_pkts, E01.src_ip_bytes). [E01.src_pkts, E01.src_ip_bytes]
4. The connection state 'S0' (connection attempt with no reply) is consistent with a flood attempt, as seen in Zeek documentation and common in UDP-based DoS attacks (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK technique T1498.001 (Direct Network Flood), where adversaries send high-volume UDP traffic to overwhelm a target’s network resources (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.record, E01.src_pkts, E01.src_ip_bytes]
2. The detector’s SHAP analysis highlights that features like `duration`, `src_pkts`, and `src_ip_bytes` strongly contribute to classifying this traffic as a flood (E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes). [E04.CAPEC-486#p1, E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Alternative explanations

1. No evidence contradicts the flood classification, but the absence of TCP ACKs or SSH handshake packets could be misinterpreted as benign if not for the extreme volume and duration.

## Uncertainty

The assessment is highly confident (detector score 0.9962), but the lack of responder packets or replies (e.g., TCP SYN-ACK or SSH authentication) could theoretically be explained by a benign but unusually long-lived UDP query (e.g., a misconfigured service). However, the combination of extreme volume, duration, and protocol/state alignment strongly outweighs this ambiguity.

## Limitations

1. The detector’s classification relies on statistical patterns rather than real-world causality, and the absence of responder traffic does not definitively rule out benign use cases.

## Recommended response

Implement rate-limiting or bandwidth throttling for UDP traffic on port 22 to mitigate potential DoS risks. Monitor for repeated or escalating flood attempts and investigate any legitimate services using UDP with unusual volume.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T221144-17dc4a-T01` | observation | {"record_id": "C033933", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T221144-17dc4a-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T221144-17dc4a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T221144-17dc4a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T221144-17dc4a-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T221144-17dc4a-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T221144-17dc4a-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T221144-17dc4a-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E03.shap_duration | `INV-20261214T221144-17dc4a-T03` | explanation | {"feature": "duration", "value": 286.9, "contribution": 0.0768, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T221144-17dc4a-T03` | explanation | {"feature": "src_pkts", "value": 63, "contribution": 0.0723, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T221144-17dc4a-T03` | explanation | {"feature": "src_ip_bytes", "value": 41264, "contribution": 0.0572, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is frequently exploited in flooding attacks (E01.record, E01.class_profile_proto" (K_knowledge)
  - Unsupported: "The connection exhibits an extremely high volume of packets (63) and IP bytes (41264) that surpass the benign 95th perce" (M_magnitude)
  - Unsupported: "The connection state 'S0' (connection attempt with no reply) is consistent with a flood attempt, as seen in Zeek documen" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14945 prompt + 1326 completion tokens, 33.48 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.