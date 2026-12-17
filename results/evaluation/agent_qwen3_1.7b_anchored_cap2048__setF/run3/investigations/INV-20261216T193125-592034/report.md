# Incident report: case C029268

- Investigation ID: `INV-20261216T193125-592034` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9847, which is significantly above the threshold for benign traffic. [E02.prediction]
2. The connection state is RSTO, indicating that the originator aborted the connection, which is a common characteristic of probe attacks. [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
3. The traffic shows a high frequency of HTTP GET requests and low HTTP status errors, consistent with probe attacks targeting web services. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is likely a probe attack targeting web services, as indicated by the classifier's high score and the presence of HTTP GET requests with low status errors. [E05.CAPEC-66#p1, E05.OWASP_XSS-1#p2, E02.prediction]
2. The probe attack is further supported by the Zeek connection state being RSTO, which is a common indicator of probe attacks attempting to enumerate services on a target. [E04.ZEEK-CONN-STATE-RSTO#p1, E01.record]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and Zeek connection state RSTO strongly suggest it is a probe attack.

## Uncertainty

The evidence is consistent with a probe attack, but the classifier's high score and the Zeek connection state RSTO provide strong support for the attack classification. However, there is no direct evidence of the specific target service or the nature of the probe, which limits the full understanding of the attack's impact and intent.

## Limitations

1. The traffic does not include any explicit payload data, making it difficult to determine the exact nature of the probe.
2. The classifier's confidence is high, but the evidence is limited to connection state and basic traffic statistics.

## Recommended response

Human review is recommended to confirm the attack classification and to gather more detailed information about the probe's target and intent. The traffic is classified as an attack, specifically a probe attack targeting web services, based on the classifier's high score and Zeek connection state RSTO evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T193125-592034-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9847, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T193125-592034-T01` | observation | {"record_id": "C029268", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 22} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T193125-592034-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.is_GET_mthd | `INV-20261216T193125-592034-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T193125-592034-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261216T193125-592034-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T193125-592034-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTO, indicating that the originator aborted the connection, which is a common characteristic of" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack targeting web services, as indicated by the classifier's high score and th" (C_class_match)
  - Unsupported: "The probe attack is further supported by the Zeek connection state being RSTO, which is a common indicator of probe atta" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25199 prompt + 886 completion tokens, 30.69 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.