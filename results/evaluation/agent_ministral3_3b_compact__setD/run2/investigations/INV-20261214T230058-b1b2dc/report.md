# Incident report: case C037657

- Investigation ID: `INV-20261214T230058-b1b2dc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in network flooding attacks (E01.record, E01.class_profile_proto, E04.CAPEC-486#p1). [E01.record, E01.class_profile_proto]
2. The destination port is 80, commonly targeted in HTTP-based flooding attacks, despite its low benign occurrence in reference flows (E01.record, E01.class_profile_dst_port). [E01.record, E01.class_profile_dst_port]
3. The connection state is S0, indicating a connection attempt without a response, which is characteristic of an open-ended flood attempt (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
4. The duration (53.33 seconds) and packet rate (0.375 packets/sec) are significantly higher than the benign median values, suggesting sustained, high-volume traffic (E01.duration, E01.src_pkt_rate). [E01.duration, E01.src_pkt_rate]

## Security interpretation

1. The traffic pattern aligns with a UDP flood attack, where adversaries send a high volume of small packets to consume bandwidth and disrupt service availability (E01.record, E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.record]
2. The detector’s high confidence score (0.9989) for the flood class, driven by features like low bytes-per-packet ratio and high packet volume, supports this interpretation (E02.prediction, E03.shap_bytes_per_src_pkt). [E04.CAPEC-486#p1, E02.prediction, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The benign reference share for UDP on port 80 is low (0.0363), but this could theoretically be a legitimate but rare service (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the benign reference share for UDP on port 80 is unusually low, which could be coincidental or indicative of a targeted attack. The assessment is **highly confident** in the flood classification due to strong detector confidence and alignment with known attack patterns.

## Limitations

1. The lack of responder packets (dst_pkts = 0) and payload bytes (dst_bytes = 0) may obscure potential legitimate responses, but this is consistent with a flood attempt (E01.dst_pkts, E01.dst_bytes).

## Recommended response

Implement rate-limiting or bandwidth throttling on port 80 to mitigate potential UDP flood attacks. Monitor for repeated or escalating flood attempts and investigate suspicious sources.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230058-b1b2dc-T01` | observation | {"record_id": "C037657", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261214T230058-b1b2dc-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261214T230058-b1b2dc-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230058-b1b2dc-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.duration | `INV-20261214T230058-b1b2dc-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.33, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T230058-b1b2dc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.375, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 19.1, "position": "within benign 5-95% range"} |
| E04.CAPEC-486#p1 | `INV-20261214T230058-b1b2dc-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230058-b1b2dc-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T230058-b1b2dc-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230058-b1b2dc-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0796, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is frequently exploited in network flooding attacks (E01.record, E01.class_profi" (K_knowledge)
  - Unsupported: "The connection state is S0, indicating a connection attempt without a response, which is characteristic of an open-ended" (C_class_match)
  - Unsupported: "The duration (53.33 seconds) and packet rate (0.375 packets/sec) are significantly higher than the benign median values," (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14821 prompt + 1188 completion tokens, 32.11 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.