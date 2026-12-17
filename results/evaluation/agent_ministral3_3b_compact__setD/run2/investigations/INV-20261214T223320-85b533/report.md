# Incident report: case C123721

- Investigation ID: `INV-20261214T223320-85b533` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `conn_state="OTH"` indicates midstream traffic with no SYN packet, aligning with potential flood or probing activity but not typical for benign flows. [E01.record, E05.ZEEK-CONN-STATE-OTH#p1]
2. The unusually long duration (142.6 seconds) and high packet volume (44 src pkts, 50 dst pkts) are within benign 5-95% ranges but exceed benign medians, supporting a flood-like pattern. [E01.duration, E01.src_pkts, E01.dst_pkts]
3. The detector’s prediction of `flood` with a score of 0.7263 is driven by features like packet rate (0.3085) and connection state (`OTH`), though SHAP contributions indicate partial model confidence. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_conn_state_SF]

## Security interpretation

1. The observed traffic aligns with **MITRE ATT&CK T1498.001 (Direct Network Flood)** or **T1499.002 (Service Exhaustion Flood)**, where sustained high-volume traffic exhausts system resources. [E04.ATTACK-T1498.001#p1, E04.ATTACK-T1499.002#p1, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The `conn_state="OTH"` and absence of HTTP activity suggest the flood may target non-HTTP services (e.g., DNS, network protocols), rather than web-based traffic. [E04.ATTACK-T1499.002#p1, E05.ZEEK-CONN-STATE-OTH#p1, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. The `conn_state="OTH"` could also indicate **probing** (e.g., SYN floods or port scanning), though MITRE ATT&CK T1071 (Passive Reconnaissance) does not explicitly map to this traffic pattern.
2. The weak SHAP contributions for `src_pkt_rate` (0.042) suggest the model may not fully capture the attack’s unique characteristics, leaving some uncertainty.

## Uncertainty

Conflicting evidence exists: while the detector strongly predicts `flood` (score 0.7263), the benign 5-95% ranges for packet volume and the rare `conn_state="OTH"` could also allow for benign or probing activity. The absence of HTTP activity and the lack of clear target/response further reduce confidence in a direct attack. **Next steps**: Investigate if the connection was targeted at a specific service (e.g., DNS, web proxy) or if it was part of a broader flood campaign. Retest with a probe-specific detector if available.

## Limitations

1. No HTTP activity detected (E01.http_trans_depth=0), limiting web-specific flood mechanisms.

## Recommended response

Monitor for repeated or escalated flooding activity. If this is part of a larger campaign, consider blocking the source IP or adjusting rate limits for the target service (e.g., 443).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223320-85b533-T01` | observation | {"record_id": "C123721", "proto": "tcp", "service": "-", "conn_state": "OTH", "history": "DTadtATFtR", "dst_port": 443} |
| E05.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T223320-85b533-T05` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.duration | `INV-20261214T223320-85b533-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 142.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T223320-85b533-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T223320-85b533-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 50, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T223320-85b533-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.7263, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T223320-85b533-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.3085, "contribution": 0.042, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261214T223320-85b533-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0535, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T223320-85b533-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T223320-85b533-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.http_trans_depth | `INV-20261214T223320-85b533-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T223320-85b533-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `conn_state="OTH"` indicates midstream traffic with no SYN packet, aligning with potential flood or" (C_class_match)
  - Unsupported: "The unusually long duration (142.6 seconds) and high packet volume (44 src pkts, 50 dst pkts) are within benign 5-95% ra" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15441 prompt + 1495 completion tokens, 35.44 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.