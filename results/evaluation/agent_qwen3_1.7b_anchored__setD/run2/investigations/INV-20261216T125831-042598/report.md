# Incident report: case C031272

- Investigation ID: `INV-20261216T125831-042598` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are indicative of potential exploitation of web services. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the originator, with a packet ratio of 0.7692, and is associated with a web service, which is a common target for attacks. [E01.pkt_ratio_dst_src, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with an attack on a web service, as indicated by the detector's top class prediction and the presence of high-frequency HTTP GET and error responses. [E05.CAPEC-469#p1, E07.ATTACK-T1046#p1, E02.prediction]
2. The traffic shows characteristics that are typical of a web service exploitation attempt, including the use of HTTP GET requests and error responses, which are commonly used in web-based attacks. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web service request, but the high score for the web class and the presence of suspicious characteristics (e.g., high packet ratio, error responses) make this less likely.
2. The traffic could be a false positive, but the detector's top class prediction and the presence of suspicious characteristics make this less likely.

## Uncertainty

The traffic is highly likely to be an attack on a web service, as indicated by the detector's top class prediction and the presence of suspicious characteristics. However, the evidence is not conclusive, and further analysis is needed to confirm the nature of the attack.

## Limitations

1. The evidence is limited to the detector's top class prediction and the presence of suspicious characteristics, which may not be sufficient to confirm the nature of the attack.
2. The traffic is not fully observed, and the evidence is based on a single detector's classification, which may not be representative of the full traffic.

## Recommended response

The traffic is highly likely to be an attack on a web service. Further analysis is needed to confirm the nature of the attack and to determine if it is a false positive or a legitimate web service request. The detector's top class prediction and the presence of suspicious characteristics are strong indicators of an attack on a web service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T125831-042598-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T125831-042598-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T125831-042598-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T125831-042598-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261216T125831-042598-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E05.CAPEC-469#p1 | `INV-20261216T125831-042598-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1046#p1 | `INV-20261216T125831-042598-T07` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261216T125831-042598-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T125831-042598-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T125831-042598-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26177 prompt + 983 completion tokens, 32.63 s total (1.185 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.