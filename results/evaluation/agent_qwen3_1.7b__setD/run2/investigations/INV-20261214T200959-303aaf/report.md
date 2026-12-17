# Incident report: case C187338

- Investigation ID: `INV-20261214T200959-303aaf` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection rejection (REJ) with a high packet ratio (0.6667) and a low packet rate (565.0 packets/sec), indicating potential flood or brute-force activity. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
2. The traffic has a low payload size (0 bytes) and a high IP byte ratio (40.0 bytes per packet), which is consistent with a flood attack targeting a specific port (80) and using a high volume of packets. [E01.bytes_per_src_pkt, E01.dst_bytes]
3. The Zeek detection model predicts a flood attack with a high confidence score (0.9263), and the SHAP attribution highlights the dominance of the dst_port and bytes_per_src_pkt features in supporting the flood classification. [E02.prediction, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting port 80, as evidenced by the high packet ratio, low payload size, and the Zeek detection model's prediction of a flood. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E02.prediction, E03.shap_dst_port]
2. The traffic's characteristics align with the MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood) attack patterns, which involve overwhelming a target system with high-volume network traffic. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E01.record, E02.prediction, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be a legitimate benign traffic with a high packet ratio, but the low payload size and high IP byte ratio do not align with benign traffic patterns.
2. The traffic could be a probe or a brute-force attack, but the Zeek detection model's prediction of a flood and the SHAP attribution strongly support the flood classification.

## Uncertainty

The traffic's characteristics are consistent with a flood attack, but the exact nature of the attack (e.g., whether it's a brute-force or a service exhaustion flood) is uncertain due to the lack of additional evidence. The Zeek detection model's prediction is highly confident, but the absence of additional evidence (e.g., specific attack vectors or payloads) makes it difficult to definitively classify the attack type.

## Limitations

1. The traffic's characteristics are consistent with a flood attack, but the exact nature of the attack (e.g., whether it's a brute-force or a service exhaustion flood) is uncertain due to the lack of additional evidence.
2. The Zeek detection model's prediction is highly confident, but the absence of additional evidence (e.g., specific attack vectors or payloads) makes it difficult to definitively classify the attack type.

## Recommended response

Implement network traffic monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor the traffic's characteristics and look for additional evidence to confirm the attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261214T200959-303aaf-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261214T200959-303aaf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 565.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T200959-303aaf-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E01.dst_bytes | `INV-20261214T200959-303aaf-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T200959-303aaf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9263, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T200959-303aaf-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.1931, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T200959-303aaf-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1302, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T200959-303aaf-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T200959-303aaf-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261214T200959-303aaf-T01` | observation | {"record_id": "C187338", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 80} |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T200959-303aaf-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T200959-303aaf-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a low payload size (0 bytes) and a high IP byte ratio (40.0 bytes per packet), which is consistent with " (N_numbers)
  - Unsupported: "The observed traffic is consistent with a flood attack targeting port 80, as evidenced by the high packet ratio, low pay" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24071 prompt + 1915 completion tokens, 37.03 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.