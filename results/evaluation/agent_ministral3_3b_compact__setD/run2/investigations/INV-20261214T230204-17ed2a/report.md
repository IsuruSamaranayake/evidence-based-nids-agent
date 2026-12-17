# Incident report: case C183165

- Investigation ID: `INV-20261214T230204-17ed2a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is commonly exploited in flooding attacks due to its lack of acknowledgment requirements (E01.record, E01.class_profile_proto). [E01.record, E01.class_profile_proto]
2. The connection duration (286.7 seconds) exceeds the benign 95th percentile (225.4 seconds) and the high packet volume (126 packets) and payload (79,000 bytes) strongly suggest sustained, high-volume traffic typical of a flood attack (E01.duration, E01.src_pkts, E01.src_bytes). [E01.duration, E01.src_pkts, E01.src_bytes]
3. The Zeek connection state `S0` (connection attempt seen, no reply) indicates an ongoing probing or flooding attempt without a response, which is characteristic of a flood attack (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed UDP traffic volume, duration, and connection state (`S0`) align with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries overwhelm network resources by sending excessive packets (E01.src_pkts, E01.src_ip_bytes, E04.ATTACK-T1498.001#p1, E04.CAPEC-48 [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.src_ip_bytes]
2. The SHAP analysis highlights `src_pkts`, `src_ip_bytes`, and `duration` as key contributors to the flood classification, reinforcing that the traffic is atypical for benign use (E03.shap_src_pkts, E03.shap_src_ip_bytes, E03.shap_duration). [E04.ATTACK-T1499.001#p1, E03.shap_src_pkts, E03.shap_src_ip_bytes, E03.shap_duration]

## Alternative explanations

1. Bruteforce attacks (e.g., SSH brute-forcing) could theoretically use UDP, but the lack of interactive protocol activity (no `dst_pkts` or HTTP depth) and the high volume of traffic make this less likely (E01.dst_pkts, E01.class_profile_service, E01.class_profile_conn_state).

## Uncertainty

Minimal uncertainty due to strong detector confidence (0.9961) and clear MITRE CAPEC/ATT&CK alignment. However, the absence of responder traffic (`dst_pkts = 0`) and the lack of interactive protocol activity (e.g., HTTP depth) could theoretically complicate attribution if the target is unresponsive or misconfigured, but this does not negate the flood classification.

## Limitations

1. The detector’s classification relies on statistical patterns in training data, which may not account for edge cases where benign traffic could theoretically mimic flood-like behavior under unusual conditions (e.g., a misconfigured network segment).

## Recommended response

Implement rate-limiting or bandwidth throttling on the target port (22) to mitigate potential DoS impact. Monitor for repeated flooding attempts and investigate if this aligns with known adversary campaigns or internal misconfigurations.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230204-17ed2a-T01` | observation | {"record_id": "C183165", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261214T230204-17ed2a-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.duration | `INV-20261214T230204-17ed2a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T230204-17ed2a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T230204-17ed2a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230204-17ed2a-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230204-17ed2a-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230204-17ed2a-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.src_ip_bytes | `INV-20261214T230204-17ed2a-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T230204-17ed2a-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E03.shap_src_pkts | `INV-20261214T230204-17ed2a-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T230204-17ed2a-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T230204-17ed2a-T03` | explanation | {"feature": "duration", "value": 286.7, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (286.7 seconds) exceeds the benign 95th percentile (225.4 seconds) and the high packet volume (1" (M_magnitude)
  - Unsupported: "The Zeek connection state `S0` (connection attempt seen, no reply) indicates an ongoing probing or flooding attempt with" (C_class_match)
  - Unsupported: "The observed UDP traffic volume, duration, and connection state (`S0`) align with MITRE ATT&CK T1498.001 (Direct Network" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15052 prompt + 1490 completion tokens, 35.28 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.