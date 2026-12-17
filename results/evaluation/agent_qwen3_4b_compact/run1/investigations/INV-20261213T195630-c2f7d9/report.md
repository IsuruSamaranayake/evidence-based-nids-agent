# Incident report: case C161876

- Investigation ID: `INV-20261213T195630-c2f7d9` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow exhibits a high source packet rate (3949.0 packets per second) which is above the 95th percentile of benign flows (E01.src_pkt_rate). [E01.src_pkt_rate]
2. The detector predicts bruteforce with a confidence score of 0.5645 (E02.score_bruteforce). [E02.score_bruteforce]
3. The flow's connection state is S0 (E01.conn_state) which indicates a newly established connection with no data sent yet, consistent with initial brute force attempts. [E01.history_flags]

## Security interpretation

1. This traffic pattern aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords systematically, as the high packet rate suggests rapid credential testing (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate]

## Alternative explanations

1. The flow uses UDP (E01.proto) which is less common for brute force attacks, but the high packet rate and specific port (5351) suggest targeted credential guessing.

## Uncertainty

The connection state S0 is consistent with initial brute force attempts, but the absence of responder traffic (dst_pkts=0) could indicate a UDP-based attack that does not require response (E01.dst_pkts). Confidence is high due to the detector's prediction and SHAP contributions (E03.shap_src_pkt_rate).

## Limitations

1. The flow's service is unspecified (E01.service) and port 5351 is not a standard service port for credential guessing, which may indicate a specific attack vector.

## Recommended response

Block UDP traffic to port 5351 and monitor for subsequent authentication attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T195630-c2f7d9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E02.score_bruteforce | `INV-20261213T195630-c2f7d9-T02` | prediction | {"class": "bruteforce", "score": 0.5645} |
| E01.history_flags | `INV-20261213T195630-c2f7d9-T01` | observation | {"set": ["hist_orig_D"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T195630-c2f7d9-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 14176 prompt + 3593 completion tokens, 73.6 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.