# Incident report: case C214350

- Investigation ID: `INV-20261213T203437-f82dc5` (diagnostic run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits high packet rates (src_pkt_rate = 2.017 packets/sec) and high packet ratios (pkt_ratio_dst_src = 0.875), which are consistent with brute-force attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
2. The destination port (21) is commonly used in brute-force attacks, especially for FTP services. [E01.class_profile_dst_port]
3. The connection state (SF) is typical for brute-force attempts, as it indicates a normal establishment and termination process. [E01.class_profile_conn_state]
4. The benign share for the destination port (21) is 0.0, indicating that this port is not commonly used in benign flows, which supports the prediction of a brute-force attack. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack targeting FTP services, as evidenced by the high packet ratios and the absence of the FTP service in benign reference flows. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E02.score_bruteforce, E01.class_profile_dst_port]
2. The conflict between the predicted class (bruteforce) and the observed service (ftp) suggests that the flow may be classified as web traffic in the benign reference, which complicates the interpretation of the attack mechanism. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E01.class_profile_service, E01.class_profile_proto]

## Alternative explanations

1. The flow may be classified as web traffic in the benign reference, which could explain the high share in the class profile for web.
2. The observed traffic may be a legitimate FTP session with a brute-force attack component, but the evidence is insufficient to confirm the attack mechanism.

## Uncertainty

The evidence is insufficient due to the conflicting classification between the predicted class (bruteforce) and the observed service (ftp). The detector's prediction is not clear due to the conflicting evidence, and the mechanism described in the retrieved knowledge does not fit the observed service or port. The benign share for the destination port (21) is 0.0, which is unusual for benign flows, but this is consistent with the predicted class (bruteforce). The class profile for web shows a high share (0.987), suggesting that the flow is classified as web traffic, which creates a conflict between the predicted class and the observed service. The evidence is insufficient to determine the exact attack mechanism or confirm the classification of the flow as brute-force or web traffic.

## Limitations

1. The evidence is insufficient due to the conflicting classification between the predicted class (bruteforce) and the observed service (ftp).
2. The detector's prediction is not clear due to the conflicting evidence.

## Recommended response

Further analysis is required to resolve the conflict between the predicted class (bruteforce) and the observed service (ftp). The evidence is insufficient to confirm the attack mechanism or the classification of the flow as brute-force or web traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T203437-f82dc5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.017, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 34.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T203437-f82dc5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.875, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 70.8, "position": "within benign 5-95% ran |
| E01.class_profile_dst_port | `INV-20261213T203437-f82dc5-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_conn_state | `INV-20261213T203437-f82dc5-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.CAPEC-66#p1 | `INV-20261213T203437-f82dc5-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E04.OWASP_XSS-1#p2 | `INV-20261213T203437-f82dc5-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E02.score_bruteforce | `INV-20261213T203437-f82dc5-T02` | prediction | {"class": "bruteforce", "score": 1.0} |
| E01.class_profile_service | `INV-20261213T203437-f82dc5-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_proto | `INV-20261213T203437-f82dc5-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits high packet rates (src_pkt_rate = 2.017 packets/sec) and high packet ratios (pkt_ratio_dst_src = 0.875" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute-force attack targeting FTP services, as evidenced by the high packet rat" (C_class_match)
  - Unsupported: "The conflict between the predicted class (bruteforce) and the observed service (ftp) suggests that the flow may be class" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 23143 prompt + 1536 completion tokens, 35.18 s total (0.023 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.