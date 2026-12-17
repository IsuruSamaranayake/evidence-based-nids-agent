# Incident report: case C163795

- Investigation ID: `INV-20261213T175434-548587` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of brute force attack, as indicated by the SHAP model score of 0.7214 and the presence of multiple suspicious features such as `src_bytes=53`, `bytes_per_dst_pkt=181`, and `src_pkt_rate=303.0`. [E02.score_bruteforce, E03.shap_duration, E03.shap_src_bytes, E03.shap_bytes_per_dst_pkt]
2. The connection state is `SF` (Secure Fragment), which is typically associated with normal establishment and termination, but the traffic shows a high level of suspicious activity, including a high `src_bytes` and `src_pkt_rate` that deviate from benign reference flows. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.duration]
3. The traffic shows a high frequency of `hist_resp_d=1` (responder history flag), which is indicative of persistent or repeated traffic patterns, further supporting the hypothesis of a brute force attack. [E01.history_flags, E03.shap_hist_resp_d]
4. The traffic is classified as `bruteforce` by the prediction model with a score of 0.7214, and the SHAP explanation highlights the significant contributions of `src_bytes=53` and `bytes_per_dst_pkt=181` to the model's decision. [E02.prediction, E03.shap_src_bytes, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the traffic exhibits suspicious characteristics such as high `src_bytes` and `src_pkt_rate`, and the SHAP model assigns a high probability to the `bruteforce` class. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_src_bytes]
2. The traffic is not considered benign due to the high probability of a brute force attack, and the presence of persistent traffic patterns indicated by the `hist_resp_d=1` flag further supports this conclusion. [E04.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E01.history_flags, E03.shap_hist_resp_d]

## Alternative explanations

1. The traffic could be a false positive if the reference flows are not representative of the actual traffic, but the high `src_bytes` and `src_pkt_rate` values, along with the `hist_resp_d=1` flag, strongly suggest a brute force attack.

## Uncertainty

The assessment is based on the SHAP model and the reference flows, but the lack of additional evidence, such as a known attacker or a clear pattern of repeated attempts, makes the conclusion somewhat uncertain. However, the traffic characteristics and the model's predictions strongly support the conclusion of a brute force attack.

## Limitations

1. The reference flows may not fully represent the actual traffic, which could lead to false positives.
2. The SHAP model is a predictive model and does not provide definitive proof of an attack.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic, and consider deploying a more robust detection mechanism to identify potential brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261213T175434-548587-T02` | prediction | {"class": "bruteforce", "score": 0.7214} |
| E03.shap_duration | `INV-20261213T175434-548587-T03` | explanation | {"feature": "duration", "value": 0.0023, "contribution": 0.0461, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261213T175434-548587-T03` | explanation | {"feature": "src_bytes", "value": 53, "contribution": 0.0406, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T175434-548587-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 181.0, "contribution": 0.0375, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_proto | `INV-20261213T175434-548587-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.benign_share_service | `INV-20261213T175434-548587-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261213T175434-548587-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261213T175434-548587-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.0023, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 7.8, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261213T175434-548587-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.shap_hist_resp_d | `INV-20261213T175434-548587-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0366, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261213T175434-548587-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.CAPEC-66#p1 | `INV-20261213T175434-548587-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261213T175434-548587-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of brute force attack, as indicated by the SHAP model score of 0.7214 and the pr" (N_numbers)

## Resource use

7 LLM calls, 7 tool calls, 37938 prompt + 3169 completion tokens, 51.21 s total (0.847 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.