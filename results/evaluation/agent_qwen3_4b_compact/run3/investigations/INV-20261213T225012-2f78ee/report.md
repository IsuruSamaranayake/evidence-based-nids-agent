# Incident report: case C040035

- Investigation ID: `INV-20261213T225012-2f78ee` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C040035 exhibits a high packet rate of 24020 packets per second, which is above the benign 95th percentile (1182.0) and aligns with rapid password guessing attempts as indicated by E01.src_pkt_rate and E03.shap_src_bytes. [E01.src_pkt_rate, E03.shap_src_bytes]
2. The connection state 'SF' (established) and short duration (0.000374 seconds) observed in C040035 are consistent with the rapid, iterative nature of brute force attacks as supported by E01.conn_state and E01.duration. [E01.duration, E01.history_flags]

## Security interpretation

1. The observed traffic pattern matches MITRE ATT&CK T1110 (Brute Force) where adversaries attempt repeated password guesses, as evidenced by E04.ATTACK-T1110#p1 and E03.shap_src_bytes. [E04.ATTACK-T1110#p1, E03.shap_src_bytes]

## Alternative explanations

1. The port 8080 is more commonly associated with flood attacks (E01.class_profile_dst_port), but the high packet rate and SHAP contributions specifically support bruteforce over flood.

## Uncertainty

The port 8080 is more typical for flood attacks (E01.class_profile_dst_port), but the high packet rate and SHAP contributions strongly indicate bruteforce. Confidence is high (90%) based on E02.prediction and E03.explanation.

## Limitations

1. The flow duration is extremely short, which may not fully capture the iterative nature of brute force attacks.

## Recommended response

Block port 8080 for password guessing attempts and implement rate limiting on the source IP.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T225012-2f78ee-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.shap_src_bytes | `INV-20261213T225012-2f78ee-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0217, "direction": "supports", "explained_class": "bruteforce"} |
| E01.duration | `INV-20261213T225012-2f78ee-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.history_flags | `INV-20261213T225012-2f78ee-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T225012-2f78ee-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 4 tool calls, 25628 prompt + 5060 completion tokens, 102.19 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.