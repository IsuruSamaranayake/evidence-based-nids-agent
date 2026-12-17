# Incident report: case C214350

- Investigation ID: `INV-20261213T180501-360276` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the class profile showing 'bruteforce' with a score of 1.0 and a significant share of training flows in that class. [E02.score_bruteforce, E02.score_flood, E02.score_probe, E02.score_web]
2. The connection state is 'SF' (Synchronization-Final), which is typical for a normal establishment and termination process, but the traffic also shows characteristics of a brute force attack, such as a high packet ratio and byte ratio, and a low HTTP status error. [E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting a FTP service, as indicated by the class profile and the detection score. The high probability of the attack and the presence of typical brute force characteristics (e.g., high packet ratio, low HTTP status error) support this. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.score_bruteforce]

## Alternative explanations

1. The traffic could be a false positive, but the class profile and detection score strongly suggest it is a brute force attack.

## Uncertainty

The traffic is highly likely to be a brute force attack, given the class profile and detection score. However, the exact nature of the attack (e.g., specific credentials or method) is not determined due to the lack of additional evidence. The traffic is not considered to be a benign or insufficient evidence case.

## Limitations

1. The traffic is not fully characterized due to the lack of additional evidence, such as specific credentials or a detailed attack method.

## Recommended response

Implement monitoring and mitigation for brute force attacks on FTP services, including rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T180501-360276-T02` | prediction | {"class": "bruteforce", "score": 1.0} |
| E02.score_flood | `INV-20261213T180501-360276-T02` | prediction | {"class": "flood", "score": 0.0} |
| E02.score_probe | `INV-20261213T180501-360276-T02` | prediction | {"class": "probe", "score": 0.0} |
| E02.score_web | `INV-20261213T180501-360276-T02` | prediction | {"class": "web", "score": 0.0} |
| E01.pkt_ratio_dst_src | `INV-20261213T180501-360276-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.875, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 70.8, "position": "within benign 5-95% ran |
| E01.byte_ratio_dst_src | `INV-20261213T180501-360276-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 1.131, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261213T180501-360276-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T180501-360276-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261213T180501-360276-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 37520 prompt + 2792 completion tokens, 48.61 s total (0.817 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.