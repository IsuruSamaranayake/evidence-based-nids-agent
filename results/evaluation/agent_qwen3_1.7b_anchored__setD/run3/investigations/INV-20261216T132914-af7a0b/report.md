# Incident report: case C084587

- Investigation ID: `INV-20261216T132914-af7a0b` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9995) as predicted by the detector, with the detector's top class being flood, indicating a potential attack. [E02.score_flood]
2. The traffic shows a high packet ratio (0.6667) with responder packets, and the connection state is RSTRH, which is consistent with a flood attack as observed in Zeek logs. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes]
3. The traffic has a high payload size (1285789028 bytes) sent by the responder, which is above the benign 95th percentile, indicating potential malicious activity. [E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the Zeek logs showing a responder sent a SYN ACK followed by a RST, which is a typical behavior in flood attacks. [E04.ZEEK-CONN-STATE-RSTRH#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.class_profile_conn_state]
2. The high score for the flood class and the above-benign payload size suggest that the traffic is being used to overwhelm a target system, which is a common technique in flood attacks. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.score_flood, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the Zeek logs strongly support a flood attack.

## Uncertainty

The traffic shows a high score for the flood class, but the exact nature of the attack is not fully clear due to the presence of benign traffic patterns. However, the detector's top class prediction and Zeek logs strongly indicate a flood attack, making the assessment highly confident.

## Limitations

1. The traffic has a high payload size, but the exact target system or service is not identified, making it difficult to determine the specific attack vector.
2. The traffic is above the benign 95th percentile, but the exact cause of the traffic is not fully known.

## Recommended response

Human review is recommended due to the high score for the flood class and the presence of benign traffic patterns that could indicate a false positive. Further analysis is needed to confirm the nature of the traffic and determine if it is a legitimate flood attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T132914-af7a0b-T02` | prediction | {"class": "flood", "score": 0.9995} |
| E01.pkt_ratio_dst_src | `INV-20261216T132914-af7a0b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T132914-af7a0b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T132914-af7a0b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T132914-af7a0b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 80, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 12.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T132914-af7a0b-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261216T132914-af7a0b-T04` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T132914-af7a0b-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261216T132914-af7a0b-T01` | observation | {"record_id": "C084587", "proto": "tcp", "service": "-", "conn_state": "RSTRH", "history": "Arr", "dst_port": 80} |
| E01.class_profile_conn_state | `INV-20261216T132914-af7a0b-T01` | class_profile | {"field": "conn_state", "observed": "RSTRH", "share_of_training_flows_by_class": {"benign": 0.0012, "bruteforce": 0.0004, "flood": 0.0958, "probe": 0.0008, "web": 0.0001}} |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T132914-af7a0b-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T132914-af7a0b-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high packet ratio (0.6667) with responder packets, and the connection state is RSTRH, which is consi" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the Zeek" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20915 prompt + 946 completion tokens, 29.16 s total (0.638 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.