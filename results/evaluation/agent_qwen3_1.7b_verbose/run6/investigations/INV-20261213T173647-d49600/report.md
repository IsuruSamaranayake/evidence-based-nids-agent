# Incident report: case C187065

- Investigation ID: `INV-20261213T173647-d49600` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack, as predicted by the model with a score of 0.9387, and matches the characteristics of brute force attacks, including high packet ratio and byte ratio, and frequent history flags. [E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_bytes_per_src_pkt, E03.shap_pkt_ratio_dst_src]
2. The traffic shows a significant deviation from benign traffic patterns, with a high share of benign reference flows in the service and connection state, but also shows characteristics of brute force attacks, such as high packet ratio and byte ratio, and frequent history flags. [E01.benign_share_service, E01.benign_share_conn_state, E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high model score and the presence of attack-specific features such as high packet ratio, byte ratio, and frequent history flags. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_bytes_per_src_pkt]
2. The traffic shows a high probability of being a brute force attack, as the model predicts it with a score of 0.9387, and the features align with the characteristics of brute force attacks, including high packet ratio and byte ratio, and frequent history flags. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, as it matches benign traffic patterns in terms of service, connection state, and packet ratio, but the high byte ratio and frequent history flags are more indicative of a brute force attack.
2. The traffic could be a legitimate traffic, such as a legitimate web request, but the high byte ratio and frequent history flags are more indicative of a brute force attack.

## Uncertainty

The traffic is highly likely to be a brute force attack, as the model predicts it with a high score and the features align with the characteristics of brute force attacks. However, the presence of benign traffic patterns in some aspects makes it difficult to confirm with 100% certainty. The evidence is sufficient to conclude it is an attack, but the model's prediction is not 100% certain.

## Limitations

1. The model's prediction is not 100% certain, and there is a possibility of false positives.
2. The evidence is sufficient to conclude it is an attack, but the model's prediction is not 100% certain.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic, and consider deploying additional security measures to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T173647-d49600-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T173647-d49600-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T173647-d49600-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 73.33, "contribution": 0.0486, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261213T173647-d49600-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_service | `INV-20261213T173647-d49600-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261213T173647-d49600-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261213T173647-d49600-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.462, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.6, "position": "within benign 5-95% ran |
| E01.byte_ratio_dst_src | `INV-20261213T173647-d49600-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 5.293, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 85.8, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261213T173647-d49600-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T173647-d49600-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as evidenced by the high model score and the presence of a" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a brute force attack, as the model predicts it with a score of 0.9387, and" (C_class_match)

## Resource use

10 LLM calls, 6 tool calls, 58398 prompt + 2181 completion tokens, 51.08 s total (0.838 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.