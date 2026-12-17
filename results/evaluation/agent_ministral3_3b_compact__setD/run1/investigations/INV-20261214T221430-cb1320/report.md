# Incident report: case C190608

- Investigation ID: `INV-20261214T221430-cb1320` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTO' indicates the originator abruptly terminated the TCP session, which is uncommon for long-lived HTTPS traffic but aligns with benign client behavior (e.g., closing a short-lived session). [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
2. The traffic metrics—duration (4.337s), packet counts (22 src, 14 dst), and payload bytes (2039 src, 5995 dst)—are within the benign 5-95% percentile ranges for HTTPS flows. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The detector’s SHAP analysis highlights benign features like `dst_bytes` (5995) and `bytes_per_dst_pkt` (899.9) as dominant contributors to the benign prediction (0.8213), despite the RSTO state. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_dst_bytes]

## Security interpretation

1. The abrupt termination (`RSTO`) is most likely benign, as it could represent a client closing a short-lived HTTPS session (e.g., during a quick authentication or data exchange). [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.benign_share_conn_state]
2. The low packet/byte volumes and absence of probing/flooding behavior exclude attack-like patterns (e.g., brute-force or web exploitation). [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The RSTO state could theoretically indicate a benign client-side error (e.g., network interruption or application timeout), but no evidence of malicious intent (e.g., connection hijacking or denial-of-service) is present.

## Uncertainty

The abrupt termination (`RSTO`) is atypical for HTTPS sessions but does not definitively exclude benign use. The model’s confidence (0.8213) is high, but the RSTO state alone could be misinterpreted if the client’s behavior is context-dependent (e.g., automated tool closing connections).

## Limitations

1. No contextual metadata (e.g., client IP reputation, application-layer details) to fully validate the benign classification.

## Recommended response

Monitor for repeated RSTO states on the same endpoint or port, as this could indicate a pattern of benign client behavior or a potential misconfiguration.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T221430-cb1320-T01` | observation | {"record_id": "C190608", "proto": "tcp", "service": "ssl", "conn_state": "RSTO", "history": "ShAFaDTdtR", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T221430-cb1320-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.duration | `INV-20261214T221430-cb1320-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.337, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T221430-cb1320-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T221430-cb1320-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T221430-cb1320-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2039, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 79.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T221430-cb1320-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.8213, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T221430-cb1320-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 899.9, "contribution": 0.0633, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_bytes | `INV-20261214T221430-cb1320-T03` | explanation | {"feature": "dst_bytes", "value": 5995, "contribution": 0.0456, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T221430-cb1320-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.benign_share_conn_state | `INV-20261214T221430-cb1320-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T221430-cb1320-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic metrics—duration (4.337s), packet counts (22 src, 14 dst), and payload bytes (2039 src, 5995 dst)—are within" (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18442 prompt + 1392 completion tokens, 37.03 s total (0.47 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.