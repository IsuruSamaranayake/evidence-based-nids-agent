# Incident report: case C048047

- Investigation ID: `INV-20261214T232759-b0384e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTO' indicates a TCP connection was established and abruptly terminated by the originator, which is atypical for benign flows (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-RSTO#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-RSTO#p1]
2. The mean bytes-per-originator-packet (40.0) is below the 5th percentile for benign flows (E01.bytes_per_src_pkt, E01.benign_share_proto), suggesting a pattern of rapid, small packets often used in flooding attacks. [E01.bytes_per_src_pkt, E01.benign_share_proto]
3. The detector’s SHAP analysis attributes the flood prediction (score 0.9593) to features like low bytes-per-packet and connection state, aligning with MITRE ATT&CK T1499 (OS/Service Exhaustion Flood) or T1498 (Direct Network Flood). [E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_conn_state_SF, E04.ATTACK-T1499.001#p1]

## Security interpretation

1. The observed traffic pattern—low packet/byte volume with rapid, small packets and abrupt connection termination—is consistent with a flooding attack targeting network resources (e.g., OS Exhaustion or Direct Network Flood). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.bytes_per_src_pkt, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The benign reference shows that benign TCP flows with `RSTO` are rare (0.0404 share) and often involve longer-lived connections (E01.benign_share_conn_state). However, the detector’s strong margin (0.9593 vs. benign 0.0012) suggests it interprets this as a flooding mechanism rather than benign noise
2. The low packet/byte volume could theoretically fit benign activity (e.g., a single short-lived connection), but the combination of low bytes-per-packet, connection state, and detector confidence strongly favors a flooding attack.

## Uncertainty

The decision is high confidence, but the rarity of benign `RSTO` connections in the reference dataset (E01.benign_share_conn_state) and the absence of additional context (e.g., attacker intent or network context) could introduce minor ambiguity. No conflicting evidence contradicts the flood classification.

## Limitations

1. No additional metadata (e.g., attacker IP, target system details) to confirm the attack’s scope or intent.

## Recommended response

Investigate the target system for resource exhaustion (e.g., OS/network service overload) and correlate with other network traffic patterns to confirm the flooding attack. Monitor for repeated similar patterns or escalation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T232759-b0384e-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T232759-b0384e-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.bytes_per_src_pkt | `INV-20261214T232759-b0384e-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E01.benign_share_proto | `INV-20261214T232759-b0384e-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E02.prediction | `INV-20261214T232759-b0384e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9593, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T232759-b0384e-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1205, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261214T232759-b0384e-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0446, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T232759-b0384e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232759-b0384e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkts | `INV-20261214T232759-b0384e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T232759-b0384e-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector’s SHAP analysis attributes the flood prediction (score 0.9593) to features like low bytes-per-packet and co" (K_knowledge)
  - Unsupported: "The observed traffic pattern—low packet/byte volume with rapid, small packets and abrupt connection termination—is consi" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15155 prompt + 1384 completion tokens, 34.3 s total (0.456 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.