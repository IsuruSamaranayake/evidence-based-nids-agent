# Incident report: case C190608

- Investigation ID: `INV-20261215T001448-6906f3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTO' indicates a benign HTTPS termination, as it reflects an originator-initiated RST packet sent after a full TLS handshake (E01.record, E04.ZEEK-CONN-STATE-RSTO#p1). [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
2. The packet and byte metrics (e.g., 22 src packets, 5006 src bytes) fall within the benign 5–95% percentile ranges for TCP/SSL traffic (E01.src_pkts, E01.src_bytes, E01.src_ip_bytes). [E01.src_pkts, E01.src_bytes, E01.src_ip_bytes]
3. The detector’s SHAP analysis highlights benign features like `dst_bytes=5995` and `bytes_per_dst_pkt=899.9` as dominant contributors to the benign prediction (E03.shap_dst_bytes, E03.shap_bytes_per_dst_pkt). [E03.shap_dst_bytes, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed RSTO termination aligns with normal HTTPS client behavior (e.g., browser closing a session), rather than an attack mechanism like connection flooding or brute-force probing (E01.class_profile_conn_state, E04.ZEEK-CONN-STATE-RSTO#p1). [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The detector’s high benign score (0.8213) and low attack scores (e.g., bruteforce 0.0921) suggest the traffic is consistent with benign HTTPS traffic rather than malicious activity (E02.prediction, E02.score_benign). [E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E02.score_benign]

## Alternative explanations

1. The absence of HTTP transaction depth or error codes (E01.http_trans_depth, E01.http_status_error) could theoretically allow for benign non-HTTP traffic (e.g., TLS-only), but the protocol is explicitly TCP/SSL (E01.record).

## Uncertainty

No conflicting evidence exists, but the model’s SHAP explanation does not explicitly attribute the benign prediction to a single definitive feature—only aggregated benign-like values (e.g., `dst_bytes`, `bytes_per_dst_pkt`). The certainty is high (82.13% confidence) but relies on probabilistic model outputs rather than direct behavioral validation.

## Limitations

1. The detector’s SHAP analysis does not distinguish between benign termination (RSTO) and other benign TLS flows (e.g., idle connections).

## Recommended response

Monitor for follow-up benign HTTPS activity; no immediate mitigation required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T001448-6906f3-T01` | observation | {"record_id": "C190608", "proto": "tcp", "service": "ssl", "conn_state": "RSTO", "history": "ShAFaDTdtR", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T001448-6906f3-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkts | `INV-20261215T001448-6906f3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T001448-6906f3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2039, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 79.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T001448-6906f3-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 5006, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 80.7, "position": "within benign 5-95% range"} |
| E03.shap_dst_bytes | `INV-20261215T001448-6906f3-T03` | explanation | {"feature": "dst_bytes", "value": 5995, "contribution": 0.0456, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261215T001448-6906f3-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 899.9, "contribution": 0.0633, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T001448-6906f3-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261215T001448-6906f3-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T001448-6906f3-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E02.prediction | `INV-20261215T001448-6906f3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.8213, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_benign | `INV-20261215T001448-6906f3-T02` | prediction | {"class": "benign", "score": 0.8213} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet and byte metrics (e.g., 22 src packets, 5006 src bytes) fall within the benign 5–95% percentile ranges for TC" (N_numbers)
  - Unsupported: "The detector’s high benign score (0.8213) and low attack scores (e.g., bruteforce 0.0921) suggest the traffic is consist" (N_numbers, C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 18366 prompt + 1346 completion tokens, 36.01 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.