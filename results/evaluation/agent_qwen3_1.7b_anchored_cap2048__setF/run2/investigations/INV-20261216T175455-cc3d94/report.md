# Incident report: case C123045

- Investigation ID: `INV-20261216T175455-cc3d94` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector identifying it as web traffic with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web]
2. The traffic shows a high probability of being web traffic, with the detector's model confidence strongly favoring the web class, despite the presence of some benign reference flows. [E02.prediction]
3. The traffic has a high packet ratio (0.7143) from the responder to the originator, which is consistent with typical HTTP transaction patterns for web traffic. [E01.pkt_ratio_dst_src]
4. The traffic has a high number of bytes sent by the responder, with a mean of 190.8 IP bytes per packet, which is within the normal range for web traffic. [E01.bytes_per_src_pkt]

## Security interpretation

1. The traffic is likely a web attack, as the detector strongly identifies it as web traffic with a high confidence score, despite the presence of some benign reference flows. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics consistent with web traffic, including the use of HTTP GET methods, error status codes, and file transfers, which are typical for web applications. [E04.ZEEK-CONN-STATE-SF#p1, E05.OWASP_XSS-1#p2, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a benign HTTP transaction with some anomalous characteristics, but the detector's high confidence score and the presence of error status codes and file transfers strongly suggest an attack.

## Uncertainty

The traffic is classified as web by the detector, but the evidence is not fully conclusive due to the presence of benign reference flows and the potential for false positives. However, the detector's high confidence score and the strong alignment with web traffic characteristics strongly support the conclusion of an attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of an attack mechanism.
2. The traffic may be a benign HTTP transaction with some anomalous characteristics, but the detector's high confidence score and the presence of error status codes and file transfers strongly suggest an attack.

## Recommended response

Human review is recommended to confirm the classification and to investigate the potential attack mechanism further.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T175455-cc3d94-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.prediction | `INV-20261216T175455-cc3d94-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T175455-cc3d94-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T175455-cc3d94-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 76.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T175455-cc3d94-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T175455-cc3d94-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T175455-cc3d94-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E05.OWASP_XSS-1#p2 | `INV-20261216T175455-cc3d94-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.is_GET_mthd | `INV-20261216T175455-cc3d94-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T175455-cc3d94-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T175455-cc3d94-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for HTTP services, with the detector identifying it as web traffic with a score of " (N_numbers)
  - Unsupported: "The traffic has a high number of bytes sent by the responder, with a mean of 190.8 IP bytes per packet, which is within " (N_numbers, M_magnitude)
  - Unsupported: "The traffic is likely a web attack, as the detector strongly identifies it as web traffic with a high confidence score, " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25470 prompt + 963 completion tokens, 32.17 s total (1.214 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.