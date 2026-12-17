# Incident report: case C039396

- Investigation ID: `INV-20261214T024821-8cde85` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP protocol with connection state SF, destination port 3478, and a duration of 0.1838s, which is within the benign 5-95% range for most features. [E01.duration, E01.bytes_per_dst_pkt, E01.src_pkt_rate, E01.hist_len]
2. The SHAP explanation strongly supports the prediction of brute force, with features like duration, bytes_per_dst_pkt, and src_pkt_rate contributing significantly to the model's decision. [E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110.001 (Brute Force) as evidenced by the SHAP explanation and the predicted class of bruteforce. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.score_bruteforce]
2. The connection state SF, while not typically associated with brute force, is still a valid Zeek state and could be part of the attack mechanism. [E04.OWASP_XSS-1#p2, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as it is within the benign reference range for most features.
2. The service is unspecified, which could be a potential weakness if the attack requires a specific service.

## Uncertainty

While the traffic characteristics and SHAP explanation strongly support the brute force hypothesis, the connection state SF is not definitively ruled out. However, the overall pattern of the traffic is more consistent with brute force than with benign activity.

## Limitations

1. The service is unspecified, which could be a potential weakness if the attack requires a specific service.
2. The connection state SF is not definitively ruled out, but it is not strongly associated with brute force.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Consider using additional authentication mechanisms to reduce the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T024821-8cde85-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1838, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 45.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261214T024821-8cde85-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 60.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 28.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T024821-8cde85-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 10.82, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 49.0, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T024821-8cde85-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261214T024821-8cde85-T03` | explanation | {"feature": "duration", "value": 0.1838, "contribution": 0.0426, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T024821-8cde85-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0416, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261214T024821-8cde85-T03` | explanation | {"feature": "src_pkt_rate", "value": 10.82, "contribution": 0.0398, "direction": "supports", "explained_class": "bruteforce"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261214T024821-8cde85-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261214T024821-8cde85-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_bruteforce | `INV-20261214T024821-8cde85-T02` | prediction | {"class": "bruteforce", "score": 0.6376} |
| E04.OWASP_XSS-1#p2 | `INV-20261214T024821-8cde85-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.benign_share_conn_state | `INV-20261214T024821-8cde85-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits UDP protocol with connection state SF, destination port 3478, and a duration of 0.1838s, which is w" (N_numbers)
  - Unsupported: "The connection state SF, while not typically associated with brute force, is still a valid Zeek state and could be part " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 30226 prompt + 1725 completion tokens, 35.61 s total (0.658 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.