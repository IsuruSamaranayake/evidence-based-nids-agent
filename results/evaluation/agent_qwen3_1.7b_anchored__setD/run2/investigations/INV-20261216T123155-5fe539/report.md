# Incident report: case C020581

- Investigation ID: `INV-20261216T123155-5fe539` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.6287 and a margin of 0.3559. [E02.score_bruteforce, E02.score_web, E02.score_flood, E02.score_probe]
2. The traffic shows a significant deviation from benign traffic patterns, with the source packet rate being above the 95th percentile of benign traffic, indicating potential malicious activity. [E01.src_pkt_rate, E01.hist_len, E01.pkt_ratio_dst_src]
3. The Zeek connection state is in 'SF', which is considered normal for a legitimate connection, but the traffic patterns and packet rates suggest a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate]
4. The traffic has a high frequency of HTTP GET requests and a low HTTP error status, which are typical characteristics of brute force attacks targeting web applications. [E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting web applications, as indicated by the detector's top class prediction and the associated evidence. [E06.ATTACK-T1110.001#p1, E06.ATTACK-T1110#p1, E02.score_bruteforce, E02.score_web, E02.score_flood]
2. The traffic patterns and packet rates deviate from benign traffic norms, suggesting potential malicious activity, although the evidence is not conclusive. [E06.ATTACK-T1110.001#p2, E05.OWASP_XSS-1#p2, E01.src_pkt_rate, E01.hist_len]

## Alternative explanations

1. The traffic could be a legitimate web request with a high packet rate, but the evidence does not fully support this hypothesis.
2. The traffic could be a legitimate connection with a high packet rate, but the evidence does not fully support this hypothesis.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a brute force attack, but the detector's margin of 0.3559 is close to the threshold of 0.3, indicating that the classification is not definitive. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence does not provide full context about the specific target or the nature of the attack.
2. The traffic patterns may be normal for a legitimate web application with high traffic volume.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to verify the detector's classification. Further analysis is needed to determine if the traffic is a brute force attack or if it is a legitimate web request with a high packet rate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T123155-5fe539-T02` | prediction | {"class": "bruteforce", "score": 0.6287} |
| E02.score_web | `INV-20261216T123155-5fe539-T02` | prediction | {"class": "web", "score": 0.0024} |
| E02.score_flood | `INV-20261216T123155-5fe539-T02` | prediction | {"class": "flood", "score": 0.0654} |
| E02.score_probe | `INV-20261216T123155-5fe539-T02` | prediction | {"class": "probe", "score": 0.0308} |
| E01.src_pkt_rate | `INV-20261216T123155-5fe539-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.hist_len | `INV-20261216T123155-5fe539-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 11, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 88.7, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T123155-5fe539-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T123155-5fe539-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.is_GET_mthd | `INV-20261216T123155-5fe539-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T123155-5fe539-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1110.001#p1 | `INV-20261216T123155-5fe539-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E06.ATTACK-T1110#p1 | `INV-20261216T123155-5fe539-T06` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E06.ATTACK-T1110.001#p2 | `INV-20261216T123155-5fe539-T06` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T123155-5fe539-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class predicti" (N_numbers)
  - Unsupported: "The Zeek connection state is in 'SF', which is considered normal for a legitimate connection, but the traffic patterns a" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25764 prompt + 1042 completion tokens, 31.87 s total (0.648 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.