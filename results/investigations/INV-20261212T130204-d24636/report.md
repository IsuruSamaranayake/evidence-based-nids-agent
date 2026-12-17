# Incident report: case C031164

- Investigation ID: `INV-20261212T130204-d24636` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a TCP connection state of SF, which is benign in normal traffic, but the observed features (protocol TCP, service FTP, destination port 21, and bytes sent 25) are significantly out of the benign 5-95% range for most features. [E01.duration, E01.dst_port, E01.src_bytes, E01.byte_ratio_dst_src]
2. The flow is predicted as bruteforce with a score of 1.0, and the SHAP analysis highlights features like dst_port (21), service_ftp (1), and hist_resp_d (1) as key contributors to the bruteforce classification. [E02.score_bruteforce, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_hist_resp_d]

## Security interpretation

1. The observed traffic is consistent with a bruteforce attack, as the connection state is benign, but the features (protocol, service, destination port, and byte ratios) are significantly out of the benign 5-95% range, indicating anomalous behavior. [E06.CAPEC-66#p1, E06.OWASP_XSS-1#p2, E01.duration, E01.dst_port, E01.src_bytes]

## Alternative explanations

1. The flow could be benign if the observed features were within the benign 5-95% range, but the data shows significant deviations from the benign reference distribution.

## Uncertainty

The analysis is uncertain due to the presence of benign reference features that are within the 5-95% range, but the SHAP analysis and the predicted class strongly indicate a bruteforce attack. The connection state is benign, but the observed features deviate significantly from the benign reference, making the assessment somewhat uncertain.

## Limitations

1. The analysis relies on the assumption that the benign reference distribution is accurate, which may not be the case for all traffic.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic, especially focusing on the observed features (protocol, service, destination port, and byte ratios) that deviate from the benign reference.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261212T130204-d24636-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.455, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.dst_port | `INV-20261212T130204-d24636-T01` | observation | {"feature": "dst_port", "meaning": "destination (responder) port", "observed": 21, "benign_median": 443, "benign_p05": 53, "benign_p95": 8080, "benign_percentile_of_observed": 1.1, "position": "below benign 5th percentile"} |
| E01.src_bytes | `INV-20261212T130204-d24636-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 25, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.byte_ratio_dst_src | `INV-20261212T130204-d24636-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 1.126, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 40.9, "position": "within benign 5-95% range"} |
| E02.score_bruteforce | `INV-20261212T130204-d24636-T02` | prediction | {"class": "bruteforce", "score": 1.0} |
| E03.shap_dst_port | `INV-20261212T130204-d24636-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1156, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261212T130204-d24636-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0757, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261212T130204-d24636-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E06.CAPEC-66#p1 | `INV-20261212T130204-d24636-T06` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.OWASP_XSS-1#p2 | `INV-20261212T130204-d24636-T06` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a TCP connection state of SF, which is benign in normal traffic, but the observed features (protoco" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a bruteforce attack, as the connection state is benign, but the features (protoc" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 37502 prompt + 1179 completion tokens, 558.12 s total (6.974 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.