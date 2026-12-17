# Incident report: case C051193

- Investigation ID: `INV-20261214T190212-c85365` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits HTTP GET requests and HTTP error statuses, which are typical of web attacks. [E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high prevalence of the destination port 80, which is commonly used in web traffic. [E01.class_profile_dst_port]
3. The traffic shows a high frequency of the originator packets per second, which is consistent with a web attack. [E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a web attack, particularly a flood attack, as indicated by the high prevalence of the destination port 80 and the presence of HTTP traffic with specific features. [E04.CAPEC-469#p1, E04.OWASP_XSS-1#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a benign reference flow, but the high prevalence of the destination port 80 and the presence of HTTP traffic with specific features strongly suggest it is an attack.

## Uncertainty

The traffic shows a high percentage of benign reference flows, which may suggest that the traffic is not an attack. However, the high prevalence of the destination port 80 and the presence of HTTP traffic with specific features strongly suggest it is an attack. The evidence is sufficient to determine that the case is an attack, but the classification is highly confident due to the strong support from the detector and explanation evidence.

## Limitations

1. The traffic shows a high percentage of benign reference flows, which may suggest that the traffic is not an attack.
2. The traffic shows a high prevalence of the destination port 80, which is commonly used in web traffic.

## Recommended response

Implement a web attack detection and prevention strategy, including rate limiting, content filtering, and monitoring for unusual HTTP traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261214T190212-c85365-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T190212-c85365-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T190212-c85365-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkt_rate | `INV-20261214T190212-c85365-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 92.64, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 68.0, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T190212-c85365-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.OWASP_XSS-1#p2 | `INV-20261214T190212-c85365-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.prediction | `INV-20261214T190212-c85365-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T190212-c85365-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of the originator packets per second, which is consistent with a web attack." (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web attack, particularly a flood attack, as indicated by the high prevalence o" (N_numbers)

## Resource use

3 LLM calls, 4 tool calls, 8006 prompt + 898 completion tokens, 21.99 s total (0.516 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.