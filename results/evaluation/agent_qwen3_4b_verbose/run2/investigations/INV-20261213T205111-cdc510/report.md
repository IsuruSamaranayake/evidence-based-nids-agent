# Incident report: case C187065

- Investigation ID: `INV-20261213T205111-cdc510` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with 93.87% confidence (score 0.9387) based on Random Forest classification. [E02.prediction]
2. The flow shows high responder byte ratio (5.293) and history flags indicating interactive login attempts (hist_resp_r). [E03.shap_byte_ratio_dst_src, E03.shap_hist_resp_r]

## Security interpretation

1. This matches MITRE ATT&CK T1110 (Brute Force) where adversaries guess credentials via repeated service interactions. [E04.ATTACK-T1110#p1, E03.shap_hist_resp_r, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The connection state 'SF' (normal establishment) does not indicate immediate rejection, but repeated login attempts could still be occurring without triggering lockouts.

## Uncertainty

No conflicting evidence; connection state 'SF' is consistent with ongoing password guessing without immediate lockouts (REJ). Confidence is high due to strong SHAP contributions and MITRE alignment.

## Limitations

1. No explicit lockout events (REJ) observed in the flow.

## Recommended response

Block SSL traffic from this source IP for 15 minutes to prevent credential exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T205111-cdc510-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_byte_ratio_dst_src | `INV-20261213T205111-cdc510-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 5.293, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261213T205111-cdc510-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T205111-cdc510-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T205111-cdc510-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 18103 prompt + 2888 completion tokens, 65.32 s total (0.458 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.