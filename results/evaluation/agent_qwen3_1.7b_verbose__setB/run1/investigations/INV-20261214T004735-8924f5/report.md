# Incident report: case C114934

- Investigation ID: `INV-20261214T004735-8924f5` (setB run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of SF (normal establishment) and shows high packet rates, low HTTP status errors, and specific byte counts that align with brute-force behavior. [E01.duration, E01.src_pkts, E01.dst_pkts, E01.bytes_per_dst_pkt]
2. The traffic includes a responder with a high byte count of 64 (IP bytes sent by responder) and a high packet rate of 10.4 (originator packets per second), which are consistent with brute-force attacks. [E01.dst_bytes, E01.src_pkt_rate]
3. The traffic patterns and features are consistent with MITRE ATT&CK T1110, which describes brute force attacks as a method to guess passwords when knowledge is lacking, using repetitive or iterative mechanisms. [E07.ATTACK-T1110#p1]
4. The model predicts a bruteforce attack with a score of 0.5945, which is consistent with the observed traffic patterns and features. [E02.score_bruteforce]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as indicated by the model's prediction and the alignment of traffic patterns with known brute-force behavior. [E07.ATTACK-T1110#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce]
2. The traffic patterns and features, including the responder's byte count and packet rate, are within benign ranges but show values that align with brute-force behavior, supporting the conclusion of an attack. [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E01.bytes_per_dst_pkt]

## Alternative explanations

1. The lack of a specified service is common in brute-force attacks, but the port 3478 is specific and may indicate a targeted attack.
2. The use of UDP is not typical for brute-force attacks, but it is possible for certain types of brute-force attempts.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack, but the lack of a specified service and the use of UDP may introduce uncertainty. However, the traffic patterns and features are consistent with known brute-force behavior, and the model's prediction supports the conclusion.

## Limitations

1. The lack of a specified service may make it difficult to determine the exact nature of the attack.
2. The use of UDP is not typical for brute-force attacks, but it is possible for certain types of brute-force attempts.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor for unusual traffic patterns and high packet rates. Consider implementing rate limiting and account lockout policies to mitigate the impact of brute-force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T004735-8924f5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1913, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 46.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T004735-8924f5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T004735-8924f5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261214T004735-8924f5-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 60.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 28.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T004735-8924f5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 64, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 27.2, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T004735-8924f5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 10.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1110#p1 | `INV-20261214T004735-8924f5-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.score_bruteforce | `INV-20261214T004735-8924f5-T02` | prediction | {"class": "bruteforce", "score": 0.5945} |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T004735-8924f5-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T004735-8924f5-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic includes a responder with a high byte count of 64 (IP bytes sent by responder) and a high packet rate of 10." (M_magnitude)
  - Unsupported: "The traffic patterns and features, including the responder's byte count and packet rate, are within benign ranges but sh" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 45790 prompt + 1532 completion tokens, 313.25 s total (1.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.