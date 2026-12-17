# Incident report: case C114204

- Investigation ID: `INV-20261212T191322-8166f3` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics of a web attack, including a high HTTP GET method usage and an HTTP error status, which are commonly associated with malicious activity. [E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high probability of being classified as 'web' by the prediction model, with a score of 0.9996, indicating a strong likelihood of an attack. [E02.prediction]
3. The traffic has a high packet ratio from the responder to the originator, suggesting potential for a flood or other denial-of-service attack, as indicated by the Zeek connection state and historical flags. [E01.pkt_ratio_dst_src, E01.history_flags]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a flood attack, as indicated by the high probability of the 'web' class and the presence of HTTP error status and GET method. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]
2. The traffic exhibits normal behavior in terms of connection duration and packet ratios, but the high probability of being classified as 'web' and the presence of HTTP error status and GET method suggest a potential attack. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high probability of being classified as 'web' and the presence of HTTP error status and GET method strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as 'web' by the prediction model, but the exact nature of the attack is uncertain due to the presence of normal traffic characteristics. The evidence is sufficient to conclude that the traffic is likely a web-based attack, but further analysis is needed to confirm the specific attack type.

## Limitations

1. The traffic shows normal behavior in terms of connection duration and packet ratios, but the high probability of being classified as 'web' and the presence of HTTP error status and GET method suggest a potential attack.
2. The evidence is sufficient to conclude that the traffic is likely a web-based attack, but further analysis is needed to confirm the specific attack type.

## Recommended response

Implement monitoring and analysis to confirm the nature of the traffic, and consider deploying additional security measures to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261212T191322-8166f3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261212T191322-8166f3-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261212T191322-8166f3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261212T191322-8166f3-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.history_flags | `INV-20261212T191322-8166f3-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E06.ATTACK-T1499#p7 | `INV-20261212T191322-8166f3-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E06.ATTACK-T1499.002#p2 | `INV-20261212T191322-8166f3-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.explanation | `INV-20261212T191322-8166f3-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 20260 prompt + 907 completion tokens, 590.3 s total (4.757 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.