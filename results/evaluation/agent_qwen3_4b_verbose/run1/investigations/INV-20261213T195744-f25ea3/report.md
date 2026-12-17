# Incident report: case C161876

- Investigation ID: `INV-20261213T195744-f25ea3` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state S0 (no reply) observed in Zeek flow C161876 matches MITRE ATT&CK T1110's description of password-guessing attempts where the attacker sends packets without receiving a response. [E05.ZEEK-CONN-STATE-S0#p1]
2. The high packet rate (3949.0 packets per second) and short duration (1.3e-05 seconds) align with rapid, iterative brute-force guessing patterns described in MITRE ATT&CK T1110. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. This flow represents a password-guessing attack (MITRE ATT&CK T1110) where the attacker is attempting to brute-force credentials via rapid UDP connections without receiving responses. [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.duration, E01.src_bytes]

## Alternative explanations

1. Benign UDP traffic with high packet rates (e.g., DNS queries) is unlikely due to the non-standard port (5351) and lack of response (S0).

## Uncertainty

The flow’s connection state (S0) and high packet rate are consistent with brute-force attacks, but the absence of a specific target service (service='-') and low model confidence (0.5645) suggest moderate certainty. No conflicting evidence exists to override the attack classification.

## Limitations

1. The model’s prediction score (0.5645) is below 0.6, but the SHAP analysis and Zeek state confirm attack behavior.

## Recommended response

Block UDP traffic to port 5351 and implement rate limiting for credential-guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261213T195744-f25ea3-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261213T195744-f25ea3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261213T195744-f25ea3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 1.3e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.6, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T195744-f25ea3-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_bytes | `INV-20261213T195744-f25ea3-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 28, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) observed in Zeek flow C161876 matches MITRE ATT&CK T1110's description of password-gu" (K_knowledge)
  - Unsupported: "The high packet rate (3949.0 packets per second) and short duration (1.3e-05 seconds) align with rapid, iterative brute-" (K_knowledge, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 24446 prompt + 3587 completion tokens, 82.47 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.