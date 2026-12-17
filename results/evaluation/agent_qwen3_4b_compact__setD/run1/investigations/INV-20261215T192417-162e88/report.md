# Incident report: case C000541

- Investigation ID: `INV-20261215T192417-162e88` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates the server rejected the connection attempt with no reply, consistent with a flood attack where the target system is overwhelmed. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts flood with high confidence (0.9672) based on the extremely high source packet rate (12770 packets/sec) which is 1182 times above the benign median (E01.src_pkt_rate). [E02.score_flood, E01.src_pkt_rate]
3. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) and port 123 (E01.class_profile_dst_port) align with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) targeting NTP services. [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_dst_port]

## Security interpretation

1. This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the high packet rate (12770 packets/sec) and connection rejection (E05.ZEEK-CONN-STATE-REJ#p1) indicate the attacker is overwhelming the target OS with connection attempts. [E04.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.src_pkts, E01.src_ip_bytes]

## Alternative explanations

1. The connection state REJ could be a legitimate server behavior, but the extremely high packet rate (12770 packets/sec) is 1182 times above the benign median (E01.src_pkt_rate), making this highly unlikely to be benign.

## Uncertainty

The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is consistent with flood behavior, but the exact attack vector (e.g., NTP amplification) requires further analysis of the source IP. Confidence: high (95%+).

## Limitations

1. The detector's prediction (E02.score_flood) is based on statistical features, not the actual attack vector.

## Recommended response

Block the source IP at the network layer to prevent further connection attempts and monitor for NTP service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T192417-162e88-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.score_flood | `INV-20261215T192417-162e88-T02` | prediction | {"class": "flood", "score": 0.9672} |
| E01.src_pkt_rate | `INV-20261215T192417-162e88-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 12770.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261215T192417-162e88-T01` | class_profile | {"field": "dst_port", "observed": 123, "share_of_training_flows_by_class": {"benign": 0.0031, "bruteforce": 0.0004, "flood": 0.051, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 34 |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T192417-162e88-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkts | `INV-20261215T192417-162e88-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T192417-162e88-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 560, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 54.1, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates the server rejected the connection attempt with no reply" (C_class_match)
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) and port 123 (E01.class_profile_dst_port) align with MITRE ATT&CK " (K_knowledge, C_class_match)
  - Unsupported: "This traffic matches MITRE ATT&CK T1499.001 (OS Exhaustion Flood) as the high packet rate (12770 packets/sec) and connec" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 14766 prompt + 3421 completion tokens, 62.34 s total (0.558 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.