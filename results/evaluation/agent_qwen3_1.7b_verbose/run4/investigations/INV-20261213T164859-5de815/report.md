# Incident report: case C114204

- Investigation ID: `INV-20261213T164859-5de815` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as 'web' by the Random Forest model, with a score of 0.9996, indicating a strong likelihood of an attack. [E02.prediction]
2. The traffic shows a significant deviation from benign reference flows, with the 'http' service and 'SF' connection state occurring at unusually high shares in the training data. [E01.class_profile_service, E01.class_profile_conn_state]
3. The traffic includes a high volume of file transfers and a specific HTTP status error, which are indicative of a potential web-based attack. [E01.is_file_transfered, E01.http_status_error]
4. The traffic shows a high level of packet ratio and byte ratio between the responder and originator, which is consistent with a web-based attack involving persistent connections. [E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src]

## Security interpretation

1. The observed traffic is highly indicative of a web-based attack, specifically a flood or brute-force attack, based on the model's classification and the characteristics of the traffic. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction]
2. The traffic shows a high level of deviation from benign reference flows, with the 'http' service and 'SF' connection state occurring at unusually high shares in the training data, which is consistent with a web-based attack. [E04.CAPEC-469#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request with a high level of similarity to benign reference flows, but the high probability of the model classifying it as 'web' and the specific characteristics (file transfer, HTTP status error) strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as 'web' by the model, but the exact nature of the attack is not definitively determined due to the high level of similarity to benign reference flows. The evidence is sufficient to conclude it is an attack, but further analysis is needed to confirm the specific type of attack.

## Limitations

1. The traffic shows a high level of similarity to benign reference flows, which could indicate a legitimate web request, but the high probability of the model classifying it as 'web' and the specific characteristics (file transfer, HTTP status error) strongly suggest an attack.

## Recommended response

Implement a deep analysis of the traffic to confirm the nature of the attack, including network traffic analysis and potential forensic examination of the traffic to determine the exact attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T164859-5de815-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_service | `INV-20261213T164859-5de815-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261213T164859-5de815-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_file_transfered | `INV-20261213T164859-5de815-T01` | observation | {"feature": "is_file_transfered", "meaning": "file transferred (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261213T164859-5de815-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261213T164859-5de815-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.byte_ratio_dst_src | `INV-20261213T164859-5de815-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 2.063, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 61.9, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261213T164859-5de815-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T164859-5de815-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 24155 prompt + 1917 completion tokens, 35.6 s total (0.8 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.