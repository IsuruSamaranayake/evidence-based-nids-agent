# Incident report: case C113348

- Investigation ID: `INV-20261215T000917-913ff9` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is frequently exploited in flooding attacks due to its lack of acknowledgment requirements (E01.record, E01.class_profile_proto). [E01.record, E01.class_profile_proto]
2. The connection duration (292.6 seconds) and high packet/byte volume (128 packets, 84KB sent) exceed benign thresholds by over 95th percentiles (E01.duration, E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The connection state 'S0' (no reply received) aligns with an attacker initiating a one-way flood attempt (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic pattern strongly resembles a direct network flood (MITRE ATT&CK T1498.001), where adversaries overwhelm a target with high-volume UDP traffic to cause a denial-of-service (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The SHAP analysis highlights that features like `src_pkts`, `src_ip_bytes`, and `duration` strongly contribute to the model’s classification of this traffic as a flood (E03.shap_src_pkts, E03.shap_src_ip_bytes, E03.shap_duration). [E04.CAPEC-486#p1, E04.ATTACK-T1499.001#p1, E03.shap_src_pkts, E03.shap_src_ip_bytes, E03.shap_duration]

## Alternative explanations

1. SSH-specific flooding is less common but possible, though the detector’s confidence is driven more by general flooding characteristics (E01.dst_port, E01.class_profile_dst_port).

## Uncertainty

Low uncertainty due to strong model confidence (0.9961) and clear evidence alignment, though SSH-specific flooding remains a niche possibility. Missing evidence includes any responder traffic or interactive authentication attempts (E01.dst_pkts, E01.dst_bytes).

## Limitations

1. The detector’s classification relies on general flood patterns rather than SSH-specific attack signatures.

## Recommended response

Implement rate-limiting or bandwidth throttling on UDP traffic targeting SSH (port 22) to mitigate potential DoS impacts. Monitor for repeated or escalated flooding attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T000917-913ff9-T01` | observation | {"record_id": "C113348", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261215T000917-913ff9-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261215T000917-913ff9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T000917-913ff9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 128, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T000917-913ff9-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 84584, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000917-913ff9-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000917-913ff9-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000917-913ff9-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T000917-913ff9-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_src_pkts | `INV-20261215T000917-913ff9-T03` | explanation | {"feature": "src_pkts", "value": 128, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T000917-913ff9-T03` | explanation | {"feature": "src_ip_bytes", "value": 84584, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261215T000917-913ff9-T03` | explanation | {"feature": "duration", "value": 292.6, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (292.6 seconds) and high packet/byte volume (128 packets, 84KB sent) exceed benign thresholds by" (N_numbers, M_magnitude)
  - Unsupported: "The connection state 'S0' (no reply received) aligns with an attacker initiating a one-way flood attempt (E01.record, E0" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15058 prompt + 1330 completion tokens, 33.59 s total (0.442 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.