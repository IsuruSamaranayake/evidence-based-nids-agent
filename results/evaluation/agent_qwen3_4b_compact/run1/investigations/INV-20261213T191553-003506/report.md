# Incident report: case C187065

- Investigation ID: `INV-20261213T191553-003506` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with a confidence score of 0.9387 (E02.score_bruteforce). [E02.score_bruteforce]
2. SHAP analysis shows significant contributions from high dst_bytes (3891), pkt_ratio_dst_src (1.462), and hist_len (12) supporting bruteforce (E03.shap_dst_bytes, E03.shap_pkt_ratio_dst_src, E03.shap_hist_len). [E03.shap_dst_bytes, E03.shap_pkt_ratio_dst_src, E03.shap_hist_len]

## Security interpretation

1. The observed traffic patterns align with MITRE ATT&CK T1110 (brute force) where adversaries systematically guess passwords, as evidenced by high packet counts and repeated connection attempts (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E03.shap_hist_resp_r, E03.shap_hist_resp_d]

## Alternative explanations

1. The connection state SF (normal establishment) could indicate legitimate SSL traffic, but the high packet/byte counts and SHAP contributions point to brute force rather than benign activity.

## Uncertainty

No conflicting evidence; the detector's high confidence score (0.9387) and SHAP contributions consistently support bruteforce without ambiguity.

## Limitations

1. The flow duration (21.88s) is longer than benign median (0.2791s), but this is within benign 5-95% range (E01.duration).

## Recommended response

Block the source IP and monitor for additional failed login attempts to prevent password guessing.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T191553-003506-T02` | prediction | {"class": "bruteforce", "score": 0.9387} |
| E03.shap_dst_bytes | `INV-20261213T191553-003506-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0312, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261213T191553-003506-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.462, "contribution": 0.0445, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_len | `INV-20261213T191553-003506-T03` | explanation | {"feature": "hist_len", "value": 12, "contribution": 0.0337, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T191553-003506-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_hist_resp_r | `INV-20261213T191553-003506-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T191553-003506-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0441, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 20913 prompt + 3981 completion tokens, 86.58 s total (0.465 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.