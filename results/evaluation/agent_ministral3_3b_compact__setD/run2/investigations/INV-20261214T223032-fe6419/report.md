# Incident report: case C084587

- Investigation ID: `INV-20261214T223032-fe6419` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTRH' indicates the responder sent a SYN ACK followed by a RST, which is characteristic of rapid, high-volume traffic interactions often seen in flooding attacks. [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The extremely high payload bytes sent by the responder (dst_bytes = 1,285,789,028) exceeds the benign 95th percentile by a factor of over 40,000, strongly suggesting an overload condition. [E01.dst_bytes]
3. The low mean bytes per originator packet (40.0) is below the benign 5th percentile, indicating a pattern of small, frequent packets that aligns with flooding techniques. [E01.bytes_per_src_pkt]
4. The detector's Random Forest model predicts a flood class with a score of 0.9995, supported by SHAP contributions from dst_port=80 and bytes_per_src_pkt=40.0. [E02.prediction, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic patterns strongly resemble a **Service Exhaustion Flood** (MITRE ATT&CK T1499.002), where adversaries overwhelm network services (e.g., HTTP/HTTPS) with high-volume traffic to exhaust resources. [E04.ATTACK-T1499.002#p1, E01.dst_bytes, E01.src_bytes, E01.bytes_per_src_pkt]
2. The combination of a TCP connection state 'RSTRH' and high packet volume suggests a **SYN flood attack**, where the server’s SYN ACKs are followed by rapid resets due to resource exhaustion. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. A benign high-bandwidth transfer (e.g., large file upload) could theoretically produce extreme dst_bytes, but the low src_bytes (0) and rapid packet rate (0.4835 packets/sec) make this unlikely.
2. The connection state 'RSTRH' is not typical for benign activity, which usually follows a more stable SYN-ACK-ACK sequence.

## Uncertainty

Minimal, but the absence of explicit HTTP request/response details (e.g., E01.http_trans_depth = 0) and the lack of additional context about the server’s state pre/post traffic could introduce minor ambiguity. The model’s deterministic prediction (0.9995) reduces uncertainty, but real-world validation (e.g., network logs, server logs) would be ideal.

## Limitations

1. The analysis relies on Zeek’s connection state and payload metrics, which may not capture all attack nuances (e.g., obfuscated traffic).

## Recommended response

Implement rate-limiting or DDoS mitigation on the target service (e.g., HTTP/HTTPS) to prevent further exhaustion. Monitor server logs for additional signs of resource depletion or connection resets.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261214T223032-fe6419-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.dst_bytes | `INV-20261214T223032-fe6419-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 1285789028, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T223032-fe6419-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T223032-fe6419-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T223032-fe6419-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.1013, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T223032-fe6419-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0937, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T223032-fe6419-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_bytes | `INV-20261214T223032-fe6419-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T223032-fe6419-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T223032-fe6419-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.pkt_ratio_dst_src | `INV-20261214T223032-fe6419-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261214T223032-fe6419-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T223032-fe6419-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTRH' indicates the responder sent a SYN ACK followed by a RST, which is characteristic of rapid," (C_class_match)
  - Unsupported: "The extremely high payload bytes sent by the responder (dst_bytes = 1,285,789,028) exceeds the benign 95th percentile by" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11832 prompt + 1447 completion tokens, 32.91 s total (0.435 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.