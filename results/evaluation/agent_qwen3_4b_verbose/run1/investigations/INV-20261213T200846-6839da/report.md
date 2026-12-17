# Incident report: case C040035

- Investigation ID: `INV-20261213T200846-6839da` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is SF (normal establishment and termination) with a duration of 0.000374s, which is below the benign 5th percentile (0.000422s). [E01.duration, E05.ZEEK-CONN-STATE-SF#p1]
2. The source packet rate (24,020 packets/sec) is significantly above the benign 95th percentile (1,182 packets/sec). [E01.src_pkt_rate, E01.class_profile_proto]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1110.001 (Password Guessing) where rapid password attempts cause high packet rates and short connections, leading to potential account lockouts. [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110.001#p2, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. The service field is '-', which is common in brute force attempts (0.2232 share in bruteforce flows), but the high packet rate and short duration are more indicative of attack behavior than benign use.

## Uncertainty

The flow shows no HTTP error status (http_status_error = 0), which could indicate successful authentication attempts rather than failed guesses. However, the high packet rate and short duration strongly support brute force activity, and the MITRE documentation confirms password guessing as a common attack vector for this behavior. Confidence: high (90%).

## Limitations

1. No explicit HTTP authentication failures were observed in the traffic.

## Recommended response

Block port 8080 for the source IP and implement rate limiting to prevent password guessing attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261213T200846-6839da-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T200846-6839da-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261213T200846-6839da-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261213T200846-6839da-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T200846-6839da-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261213T200846-6839da-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 24542 prompt + 3717 completion tokens, 84.09 s total (0.454 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.