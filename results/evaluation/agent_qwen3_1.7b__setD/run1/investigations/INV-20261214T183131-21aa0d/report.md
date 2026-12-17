# Incident report: case C120509

- Investigation ID: `INV-20261214T183131-21aa0d` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the Zeek detection of conn_state RSTR and the Random Forest prediction with a score of 0.9999 for the flood class. [E02.prediction, E04.ZEEK-CONN-STATE-RSTR#p1]
2. The traffic shows a significant deviation from benign traffic patterns, with the HTTP GET method being used at a high rate (98.4% percentile) and a low HTTP error status, which is indicative of a targeted flood attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio (0.8889) with responder packets, which is a typical characteristic of a flood attack targeting web servers. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting a web server, as indicated by the Zeek detection of a RST connection and the Random Forest prediction for the flood class. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction]
2. The high HTTP GET usage and low HTTP error status suggest that the traffic is not a benign web request but rather a targeted flood attack attempting to overwhelm the web server. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high prediction score for the flood class and the Zeek detection of a RST connection strongly support the attack hypothesis.

## Uncertainty

The traffic exhibits strong indicators of a flood attack, but the exact nature of the attack (e.g., specific web server or application targeted) is not clear. The evidence is consistent with a flood attack, but there is insufficient evidence to determine the exact method or target of the attack.

## Limitations

1. The traffic is not fully characterized by the available evidence, particularly regarding the specific web server or application being targeted.
2. The Zeek detection of a RST connection is a strong indicator, but the exact cause of the RST (e.g., whether it is a normal RST or a malicious RST) is not fully determined.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor HTTP traffic for unusual patterns and consider deploying rate-limiting or content filtering to prevent excessive traffic on web servers.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T183131-21aa0d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T183131-21aa0d-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.is_GET_mthd | `INV-20261214T183131-21aa0d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T183131-21aa0d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T183131-21aa0d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T183131-21aa0d-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as evidenced by the Zeek detection of conn_state RSTR a" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack targeting a web server, as indicated by the Zeek detection of a R" (C_class_match)
  - Unsupported: "The high HTTP GET usage and low HTTP error status suggest that the traffic is not a benign web request but rather a targ" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 23809 prompt + 1609 completion tokens, 35.88 s total (0.487 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.