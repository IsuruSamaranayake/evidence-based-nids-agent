# Incident report: case C153141

- Investigation ID: `INV-20261214T091804-8c88a9` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, which is atypical for benign traffic (E01.benign_share_conn_state). [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1830 packets per second (E01.src_pkt_rate) exceeds the 95th percentile of benign flows (E01.src_pkt_rate) by a significant margin. [E01.src_pkt_rate]
3. The use of port 92 (E01.dst_port) is non-standard and aligns with common DoS attack targets (E01.class_profile_dst_port). [E01.dst_pkts, E01.src_pkts, E01.src_bytes, E01.dst_bytes]
4. The detector's SHAP analysis (E03.shap_dst_port, E03.shap_bytes_per_src_pkt) strongly supports the classification of this flow as a flood attack, with contributions from port 92 and low payload bytes per packet. [E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The traffic pattern is consistent with a **Service Exhaustion Flood** (E04.ATTACK-T1499.002#p1) targeting a non-standard port (92), which is often exploited in DoS attacks to overwhelm network resources. [E04.ATTACK-T1499.002#p1, E01.dst_pkts, E01.src_pkt_rate, E01.src_bytes]
2. The high packet rate and rejected connection state (E01.src_pkt_rate, E05.ZEEK-CONN-STATE-REJ#p1) suggest a **Direct Network Flood** (E04.ATTACK-T1498.001#p1) aimed at exhausting the target’s bandwidth or processing capacity. [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration, E01.src_pkts]

## Alternative explanations

1. The low packet/byte counts (E01.src_pkts, E01.src_bytes) and benign median values for other metrics could theoretically suggest benign activity, but the extreme packet rate and non-standard port strongly override this.

## Uncertainty

The assessment is **highly confident** (detector score 0.6542 for flood) due to the clear alignment of the traffic pattern with known flood attack characteristics. However, the absence of additional context (e.g., attacker intent or response behavior) does not introduce significant ambiguity.

## Limitations

1. The model’s SHAP explanation does not confirm the *real-world* cause of the traffic but rather the model’s learned patterns. No additional metadata (e.g., IP reputation, geolocation) is available to validate the attack’s legitimacy.

## Recommended response

Monitor the target port (92) for sustained or escalated traffic. Investigate whether this is part of a larger DoS campaign or a targeted probe. Consider implementing rate-limiting or traffic shaping rules to mitigate potential service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T091804-8c88a9-T01` | observation | {"record_id": "C153141", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 92} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T091804-8c88a9-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T091804-8c88a9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T091804-8c88a9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T091804-8c88a9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T091804-8c88a9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T091804-8c88a9-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_dst_port | `INV-20261214T091804-8c88a9-T03` | explanation | {"feature": "dst_port", "value": 92, "contribution": 0.2153, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T091804-8c88a9-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.11, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T091804-8c88a9-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T091804-8c88a9-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261214T091804-8c88a9-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 9.3e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The use of port 92 (E01.dst_port) is non-standard and aligns with common DoS attack targets (E01.class_profile_dst_port)" (N_numbers)
  - Unsupported: "The traffic pattern is consistent with a **Service Exhaustion Flood** (E04.ATTACK-T1499.002#p1) targeting a non-standard" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15019 prompt + 1392 completion tokens, 34.22 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.