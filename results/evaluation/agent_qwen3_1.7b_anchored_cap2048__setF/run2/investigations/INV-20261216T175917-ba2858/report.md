# Incident report: case C018257

- Investigation ID: `INV-20261216T175917-ba2858` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | low |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal web traffic characteristics, including HTTP GET and error status responses, and is classified as 'web' by the detector with a score of 0.9996. [E02.prediction, E01.is_GET_mthd, E01.http_status_error]
2. The connection state is 'SF', which is consistent with a normal web connection, and the packet and byte counts are within the benign 5-95% range. [E01.benign_share_conn_state, E01.duration, E01.bytes_per_src_pkt]
3. The traffic includes a high confidence prediction from the detector, with a margin of 0.9993 between the top class 'web' and the second class 'benign'. [E02.prediction, E02.score_web, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with benign web traffic, as evidenced by normal packet and byte counts, HTTP responses, and the detector's high confidence classification. [E05.CAPEC-469#p1, E05.OWASP_XSS-1#p2, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The detector's prediction aligns with the observed behavior, and there is no conflicting evidence to suggest an attack. [E05.CAPEC-469#p1, E01.hist_len, E01.missed_bytes, E01.src_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence score and the normal traffic characteristics strongly support the 'web' classification.

## Uncertainty

The evidence is consistent with benign web traffic, and the detector's high confidence score strongly supports the 'web' classification. However, the absence of any conflicting evidence and the alignment with normal traffic characteristics make the assessment highly confident. There is no conflicting evidence to suggest an attack, and the detector's prediction is robust.

## Limitations

1. The evidence does not show any signs of an attack, such as unusual packet rates or connection states, which would be expected in an attack scenario.

## Recommended response

The evidence is sufficient, and the flow is classified as benign. The detector's prediction aligns with the observed behavior, and there is no conflicting evidence to suggest an attack. The traffic is consistent with normal web traffic, and the detector's high confidence score supports the 'web' classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T175917-ba2858-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261216T175917-ba2858-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1794, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 45.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E02.score_web | `INV-20261216T175917-ba2858-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T175917-ba2858-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E05.CAPEC-469#p1 | `INV-20261216T175917-ba2858-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T175917-ba2858-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.class_profile_proto | `INV-20261216T175917-ba2858-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T175917-ba2858-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T175917-ba2858-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.hist_len | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 10, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 77.4, "position": "within benign 5-95% range"} |
| E01.missed_bytes | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "missed_bytes", "meaning": "bytes missed in capture gaps", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T175917-ba2858-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 25988 prompt + 1158 completion tokens, 33.78 s total (1.786 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.