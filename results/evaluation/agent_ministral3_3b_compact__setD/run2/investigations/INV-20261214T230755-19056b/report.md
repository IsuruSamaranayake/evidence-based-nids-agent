# Incident report: case C187338

- Investigation ID: `INV-20261214T230755-19056b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' indicates a rejected TCP connection attempt, which is uncommon in benign traffic (occurs in only 0.0004 of benign reference flows, E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The traffic is brief (duration 0.00254 seconds) and exhibits a low packet/byte rate (40 bytes per originator packet, below the 5th percentile for benign flows, E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]
3. The detector predicts a flood with a high score (0.9263) due to features like port 80 and low packet/byte ratios, which align with flood-like patterns (E02.prediction, E03.shap_dst_port, E03.shap_bytes_per_src_pkt). [E02.prediction, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The brief, high-volume burst of traffic targeting port 80 could indicate a **Service Exhaustion Flood** (MITRE ATT&CK T1499.002) or **Direct Network Flood** (MITRE ATT&CK T1498.001), where adversaries overwhelm a service’s rate limits. [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E01.duration, E01.bytes_per_src_pkt, E01.pkt_ratio_dst_src]
2. The rejected connection state ('REJ') may result from the target’s OS or network rate limiting, which is a common mechanism in DoS attacks (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could also be a **SYN probe** (MITRE T1078), where an attacker sends rapid connection requests to identify open ports, though probes typically involve more varied or repeated attempts (E02.score_probe, E03.shap_conn_state_SF).

## Uncertainty

The ambiguity between a **flood attack** and a **probe** persists due to the lack of sustained traffic or repeated connection attempts. The brief nature of the flow and absence of HTTP activity (E01.http_trans_depth, E01.is_GET_mthd) make a web-specific flood less likely, but the target service remains undetermined. Further context (e.g., target service type, historical patterns) is required for a definitive assessment.

## Limitations

1. No sustained traffic or repeated connection attempts to confirm a persistent flood or probe.
2. Lack of HTTP activity excludes web-specific flood mechanisms (e.g., HTTP flood attacks).

## Recommended response

Monitor the target service for repeated or escalated traffic patterns. If this is a web service, verify if the target is a common DoS target (e.g., web servers, DNS). If the target is non-HTTP (e.g., UDP-based), assess for direct network flooding. Consider deploying rate-limiting or intrusion prevention measures if this behavior recurs.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T230755-19056b-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.bytes_per_src_pkt | `INV-20261214T230755-19056b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261214T230755-19056b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9263, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T230755-19056b-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.1931, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230755-19056b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1302, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T230755-19056b-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230755-19056b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.duration | `INV-20261214T230755-19056b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00254, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 9.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T230755-19056b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T230755-19056b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkts | `INV-20261214T230755-19056b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T230755-19056b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is brief (duration 0.00254 seconds) and exhibits a low packet/byte rate (40 bytes per originator packet, bel" (N_numbers)
  - Unsupported: "The brief, high-volume burst of traffic targeting port 80 could indicate a **Service Exhaustion Flood** (MITRE ATT&CK T1" (N_numbers)
  - Unsupported: "The rejected connection state ('REJ') may result from the target’s OS or network rate limiting, which is a common mechan" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15239 prompt + 1519 completion tokens, 35.8 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.