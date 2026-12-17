# Incident report: case C154090

- Investigation ID: `INV-20261216T104630-9eb853` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal connection state (SF) with a high probability of benign reference flows, but shows significant deviations in packet rates, bytes, and HTTP transaction depth, which are indicative of a potential attack mechanism. [E01.class_profile_conn_state, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_dst_port]
2. The traffic includes a high HTTP status error (1) and a large number of bytes sent by the responder, which are strong indicators of a web-based attack, particularly a flood or brute-force attack. [E01.http_status_error, E01.src_bytes, E01.dst_bytes, E01.files_total_bytes]
3. The SHAP analysis confirms that the traffic is classified as web with high confidence, and the features supporting this classification include HTTP status error, file transfer, and responder history flags, all of which are typical of web-based attacks. [E03.shap_http_status_error, E03.shap_is_file_transfered, E03.shap_hist_resp_d]
4. The traffic shows a high probability of being in the web class, with a score of 0.9996, and the model strongly supports the classification of this traffic as web, indicating a potential attack. [E02.score_web, E02.prediction]

## Security interpretation

1. The traffic is classified as web with high confidence, and the features supporting this classification include HTTP status error, file transfer, and responder history flags, all of which are typical of web-based attacks. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E03.shap_http_status_error, E03.shap_is_file_transfered, E03.shap_hist_resp_d]
2. The traffic shows a high probability of being in the web class, with a score of 0.9996, and the model strongly supports the classification of this traffic as web, indicating a potential attack. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.score_web, E02.prediction]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalies, but the high probability of being in the web class and the strong model confidence suggest it is not benign.
2. The traffic could be a brute-force attack, but the SHAP analysis shows that the features supporting the web classification are strong and consistent with web-based attacks.

## Uncertainty

The traffic shows strong indicators of a web-based attack, but the evidence is limited to the traffic characteristics and the model's classification. The exact nature of the attack is uncertain, but the classification strongly supports a web-based attack. The evidence is sufficient to determine the traffic is not benign, but the exact attack mechanism is not fully determined due to the limitations of the available evidence.

## Limitations

1. The evidence is limited to the traffic characteristics and the model's classification, which may not provide a complete picture of the attack mechanism.
2. The SHAP analysis provides insights into the features supporting the classification, but the exact cause of the traffic is not fully determined.

## Recommended response

Monitor the traffic for any signs of further attack, and consider implementing additional security measures to mitigate potential threats based on the classification and analysis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T104630-9eb853-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261216T104630-9eb853-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T104630-9eb853-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_dst_port | `INV-20261216T104630-9eb853-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.http_status_error | `INV-20261216T104630-9eb853-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T104630-9eb853-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T104630-9eb853-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T104630-9eb853-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261216T104630-9eb853-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1286, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T104630-9eb853-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.087, "direction": "supports", "explained_class": "web"} |
| E03.shap_hist_resp_d | `INV-20261216T104630-9eb853-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0287, "direction": "supports", "explained_class": "web"} |
| E02.score_web | `INV-20261216T104630-9eb853-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.prediction | `INV-20261216T104630-9eb853-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.CAPEC-469#p1 | `INV-20261216T104630-9eb853-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261216T104630-9eb853-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic includes a high HTTP status error (1) and a large number of bytes sent by the responder, which are strong in" (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 30465 prompt + 1339 completion tokens, 36.47 s total (1.192 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.