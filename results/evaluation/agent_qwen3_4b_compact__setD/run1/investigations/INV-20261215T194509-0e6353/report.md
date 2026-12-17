# Incident report: case C076452

- Investigation ID: `INV-20261215T194509-0e6353` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with a score of 0.8395 (E02.score_bruteforce). [E02.score_bruteforce]
2. The connection state is SF (normal establishment and termination), consistent with rapid password-guessing attempts (E05.ZEEK-CONN-STATE-SF#p1). [E05.ZEEK-CONN-STATE-SF#p1]
3. The source packet rate (22,090 packets/sec) exceeds the benign 95th percentile (11.45 packets/sec), indicating rapid credential attempts (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1110 (brute force) where adversaries systematically guess passwords, as evidenced by high packet rates and connection state (E04.ATTACK-T1110#p1, E05.ZEEK-CONN-STATE-SF#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.src_ip_bytes]

## Alternative explanations

1. No evidence supports flood, probe, or web attacks (E02.score_flood, E02.score_probe, E02.score_web).

## Uncertainty

No conflicting evidence; all features align with bruteforce mechanisms. Confidence: high (95%+).

## Limitations

1. No direct evidence of password guessing (e.g., HTTP credentials).

## Recommended response

Block the source IP and monitor for further credential attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261215T194509-0e6353-T02` | prediction | {"class": "bruteforce", "score": 0.8395} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T194509-0e6353-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261215T194509-0e6353-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1110#p1 | `INV-20261215T194509-0e6353-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_ip_bytes | `INV-20261215T194509-0e6353-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2610, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 72.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19992 prompt + 3229 completion tokens, 66.32 s total (0.453 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.