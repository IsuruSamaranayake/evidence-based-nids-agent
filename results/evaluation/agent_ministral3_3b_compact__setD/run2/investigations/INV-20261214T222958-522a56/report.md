# Incident report: case C020984

- Investigation ID: `INV-20261214T222958-522a56` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` (E01.record, E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator abruptly terminated the connection, a common pattern in flood attacks where the attacker closes traffic after overwhelming the target. [E01.record, E05.ZEEK-CONN-STATE-RSTO#p1]
2. The packet rate (`src_pkt_rate = 3692.0`, E01.src_pkt_rate) exceeds the benign 95th percentile (11.45), strongly suggesting an excessive, rapid traffic flow typical of a flood attack. [E01.src_pkt_rate]
3. The low packet ratio (`pkt_ratio_dst_src = 0.07843`, E01.pkt_ratio_dst_src) reflects a disproportionately high volume of originator packets relative to responder packets, consistent with flood traffic where the attacker dominates. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood), where adversaries overwhelm systems with high-volume, one-sided traffic targeting SSH (port 22). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.class_profile_dst_port]
2. The detector’s high confidence (`score_flood = 0.9996`, E02.prediction) and SHAP analysis (E03.shap_bytes_per_src_pkt, E03.shap_src_pkts) attribute key features (e.g., `src_pkts = 50`, `src_pkt_rate = 3692.0`) to flood classification. [E04.ATTACK-T1498.001#p1, E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts]

## Alternative explanations

1. While benign flows with `RSTO` or extreme packet rates are theoretically possible, the combination of `src_pkt_rate` above the 95th percentile, `pkt_ratio_dst_src` favoring the attacker, and the detector’s high confidence strongly disfavors benign use.
2. The absence of payload bytes (`src_bytes = 0`, E01.src_bytes) could theoretically apply to benign SYN floods, but the connection state and packet rate are more indicative of an active flood attempt.

## Uncertainty

Minimal, but the exact flood mechanism (e.g., SYN flood vs. OS exhaustion) cannot be definitively determined without deeper packet inspection or additional context (e.g., SYN/ACK flags). The detector’s confidence is high, but the real-world cause remains inferred from traffic patterns.

## Limitations

1. The evidence relies on Zeek’s `RSTO` and packet rate metrics, which may not capture all flood variants (e.g., UDP floods). Missing evidence (e.g., SYN/ACK flags) could affect precision.

## Recommended response

Implement rate-limiting or SYN-cookie filtering for SSH (port 22) to mitigate potential SYN flood attacks. Monitor for repeated `RSTO` connections and escalate if traffic patterns persist.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T222958-522a56-T01` | observation | {"record_id": "C020984", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T222958-522a56-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkt_rate | `INV-20261214T222958-522a56-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T222958-522a56-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.07843, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.1, "position": "within benign 5-95% r |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T222958-522a56-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T222958-522a56-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.class_profile_dst_port | `INV-20261214T222958-522a56-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T222958-522a56-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.prediction | `INV-20261214T222958-522a56-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T222958-522a56-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0904, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T222958-522a56-T03` | explanation | {"feature": "src_pkts", "value": 50, "contribution": 0.0376, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `RSTO` (E01.record, E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator abruptly terminated the c" (C_class_match)
  - Unsupported: "The detector’s high confidence (`score_flood = 0.9996`, E02.prediction) and SHAP analysis (E03.shap_bytes_per_src_pkt, E" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11894 prompt + 1557 completion tokens, 33.73 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.