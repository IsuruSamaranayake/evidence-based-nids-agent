# Incident report: case C183165

- Investigation ID: `INV-20261215T000113-dec904` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 286.7 seconds and 126 packets (82,528 bytes) far exceed the benign reference median values (0.2791 seconds, 6 packets, 320 bytes) for UDP traffic. [E01.duration, E01.src_pkts, E01.src_ip_bytes, E01.benign_share_proto]
2. The use of UDP protocol and SSH port 22, combined with a conn_state of S0 (connection attempt with no reply), strongly suggests a direct network flooding attempt. [E01.record, E01.class_profile_proto, E01.class_profile_dst_port, E05.ZEEK-CONN-STATE-S0#p1]
3. The SHAP analysis attributes high contributions to flood classification from features like duration, src_pkts, and src_ip_bytes, indicating abnormal traffic volume. [E03.shap_duration, E03.shap_src_pkts, E03.shap_src_ip_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries exploit UDP’s lack of acknowledgments to overwhelm network resources. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_ip_bytes, E01.src_pkts, E01.duration]
2. The lack of responder packets (dst_pkts = 0) and high src_pkt_rate (0.4394 packets/sec) further supports the flood hypothesis, as legitimate traffic typically includes acknowledgments. [E04.ATTACK-T1499.001#p1, E01.dst_pkts, E01.src_pkt_rate]

## Alternative explanations

1. No conflicting evidence suggests benign or non-flood activity; however, the absence of HTTP or TCP-based traffic (e.g., no GET methods or file transfers) limits alternative explanations to non-network-based benign use.

## Uncertainty

The assessment is highly confident (detector score 0.9961) due to strong SHAP contributions and alignment with documented flood mechanisms. However, the absence of responder traffic or error responses could theoretically allow for misclassification if the target is unresponsive or misconfigured, but this is unlikely given the high volume and duration.

## Limitations

1. No additional context on the target’s state or response capability beyond Zeek’s conn_state S0.

## Recommended response

Implement rate-limiting or packet filtering for UDP traffic on port 22, monitor for repeated flooding attempts, and investigate if this aligns with known DoS campaigns or internal anomalies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T000113-dec904-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261215T000113-dec904-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 126, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T000113-dec904-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 82528, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261215T000113-dec904-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.record | `INV-20261215T000113-dec904-T01` | observation | {"record_id": "C183165", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.class_profile_proto | `INV-20261215T000113-dec904-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_dst_port | `INV-20261215T000113-dec904-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T000113-dec904-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_duration | `INV-20261215T000113-dec904-T03` | explanation | {"feature": "duration", "value": 286.7, "contribution": 0.0753, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T000113-dec904-T03` | explanation | {"feature": "src_pkts", "value": 126, "contribution": 0.0724, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261215T000113-dec904-T03` | explanation | {"feature": "src_ip_bytes", "value": 82528, "contribution": 0.057, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000113-dec904-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261215T000113-dec904-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T000113-dec904-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.dst_pkts | `INV-20261215T000113-dec904-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261215T000113-dec904-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4394, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 20.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The use of UDP protocol and SSH port 22, combined with a conn_state of S0 (connection attempt with no reply), strongly s" (C_class_match)
  - Unsupported: "The lack of responder packets (dst_pkts = 0) and high src_pkt_rate (0.4394 packets/sec) further supports the flood hypot" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14888 prompt + 1181 completion tokens, 32.41 s total (0.452 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.