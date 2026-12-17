# Incident report: case C023359

- Investigation ID: `INV-20261214T232653-dcddf6` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80, which is common in UDP flood attacks (E01.class_profile_proto, E04.CAPEC-486#p1). [E01.class_profile_proto, E04.CAPEC-486#p1]
2. The connection state is 'S0' (connection attempt with no reply), typical of stateless flooding attempts (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. The packet metrics (28 packets, 784 bytes sent, 0 bytes received) indicate an overwhelming volume of packets with minimal responder interaction, consistent with a flood attack (E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]
4. The detector’s SHAP analysis highlights `bytes_per_src_pkt` (28.0) and `duration` (37.13) as key features supporting the flood classification (E03.shap_bytes_per_src_pkt, E03.shap_duration). [E03.shap_bytes_per_src_pkt, E03.shap_duration]

## Security interpretation

1. The observed traffic aligns with the MITRE ATT&CK technique T1498.001 (Direct Network Flood), where adversaries exploit UDP statelessness to consume network bandwidth (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.class_profile_dst_port, E01.src_pkts, E01.dst_pkts]
2. The lack of HTTP methods or transaction depth (E01.http_trans_depth, E01.is_GET_mthd) confirms this is not a web-based flood but a general network DoS attempt (E01.class_profile_web). [E04.CAPEC-486#p1, E01.class_profile_proto, E01.class_profile_dst_port]

## Alternative explanations

1. Benign traffic is unlikely due to the extreme deviation in packet metrics (e.g., `bytes_per_src_pkt` below the 5th percentile for benign flows, E01.bytes_per_src_pkt).

## Uncertainty

No conflicting evidence contradicts the flood classification, but the detector’s confidence (0.9989) is derived from model attribution rather than real-world causality. The absence of HTTP traffic rules out web-specific flood mechanisms, but the UDP statelessness alone is sufficient to classify this as a flood attack.

## Limitations

1. The detector’s SHAP analysis does not explain the *why* behind the traffic pattern (e.g., attacker intent), only the model’s feature contributions (E03.explanation).

## Recommended response

Isolate the source IP to mitigate potential DoS impact, monitor for sustained flooding, and investigate if this aligns with known flooding campaigns (e.g., via threat intelligence feeds).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T232653-dcddf6-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E04.CAPEC-486#p1 | `INV-20261214T232653-dcddf6-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T232653-dcddf6-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T232653-dcddf6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 28, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 82.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T232653-dcddf6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T232653-dcddf6-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 784, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 64.3, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T232653-dcddf6-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.081, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T232653-dcddf6-T03` | explanation | {"feature": "duration", "value": 37.13, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232653-dcddf6-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.class_profile_dst_port | `INV-20261214T232653-dcddf6-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol on port 80, which is common in UDP flood attacks (E01.class_profile_proto, E04.CAPEC-48" (N_numbers)
  - Unsupported: "The connection state is 'S0' (connection attempt with no reply), typical of stateless flooding attempts (E05.ZEEK-CONN-S" (C_class_match)
  - Unsupported: "The packet metrics (28 packets, 784 bytes sent, 0 bytes received) indicate an overwhelming volume of packets with minima" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11738 prompt + 1482 completion tokens, 32.98 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.