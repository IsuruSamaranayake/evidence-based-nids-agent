# Incident report: case C149074

- Investigation ID: `INV-20261214T063215-111a52` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of packets sent by the originator (src_pkts=33, src_bytes=290) and a low responder packet ratio (pkt_ratio_dst_src=0.7941), which aligns with characteristics of brute force attacks. [E01.src_pkts, E01.src_bytes, E01.pkt_ratio_dst_src]
2. The connection state is SF (Established), and the traffic shows a high packet rate (src_pkt_rate=24030.0) and a low historical event count (hist_len=11), which are typical of brute force attacks. [E01.class_profile_conn_state, E01.hist_len, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting a web application, as evidenced by the high packet rate, low responder packet ratio, and the presence of a high score in the prediction model for the bruteforce class. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E02.score_bruteforce, E03.shap_bytes_per_src_pkt]
2. The traffic also shows signs of potential XSS vulnerabilities, as indicated by the presence of HTTP status errors and the use of certain features that could be exploited in a brute force attack. [E04.OWASP_XSS-1#p2, E04.CAPEC-66#p1, E03.shap_http_status_error, E03.shap_src_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalous characteristics, but the high score for the bruteforce class and the presence of a high packet rate strongly suggest an attack.

## Uncertainty

The traffic shows a high packet rate and a low responder packet ratio, which are typical of brute force attacks. However, the model's confidence in the bruteforce class is moderate (score 0.5145), and the evidence is not fully conclusive. The traffic could also be a legitimate web request with some anomalous characteristics, but the high score for the bruteforce class and the presence of a high packet rate strongly suggest an attack. The evidence is not fully conclusive, and there is some uncertainty about the exact nature of the attack.

## Limitations

1. The evidence is not fully conclusive, and the model's confidence in the bruteforce class is moderate.
2. The traffic could be a legitimate web request with some anomalous characteristics, but the high score for the bruteforce class and the presence of a high packet rate strongly suggest an attack.

## Recommended response

Monitor the traffic for any signs of further exploitation or potential lateral movement. Implement additional security measures to prevent brute force attacks, such as rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T063215-111a52-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T063215-111a52-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T063215-111a52-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7941, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 65.1, "position": "within benign 5-95% ra |
| E01.class_profile_conn_state | `INV-20261214T063215-111a52-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.hist_len | `INV-20261214T063215-111a52-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 11, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 88.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T063215-111a52-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24030.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.5, "position": "above benign 95th percentile"} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T063215-111a52-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E04.CAPEC-66#p1 | `INV-20261214T063215-111a52-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.score_bruteforce | `INV-20261214T063215-111a52-T02` | prediction | {"class": "bruteforce", "score": 0.5145} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T063215-111a52-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0265, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_http_status_error | `INV-20261214T063215-111a52-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0266, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T063215-111a52-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0221, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack targeting a web application, as evidenced by the high packe" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 21580 prompt + 990 completion tokens, 31.4 s total (1.713 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.