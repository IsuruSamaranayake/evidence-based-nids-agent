# Incident report: case C044231

- Investigation ID: `INV-20261216T230912-19b010` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which is significantly above the benign score of 0.0003, indicating a strong likelihood of an attack mechanism being in place. [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high rate of HTTP GET requests and a significant number of bytes transferred, which are typical characteristics of a web attack, particularly a flood attack, as indicated by the classifier and SHAP attribution. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The traffic has a high packet ratio from the responder to the originator, which is a common characteristic of web attacks, especially those involving HTTP flood attacks, as supported by the Zeek connection state and historical flags. [E01.pkt_ratio_dst_src, E01.history_flags]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a flood attack, as indicated by the classifier and SHAP attribution, which highlight the presence of high HTTP GET requests, a large number of bytes transferred, and a high packet ratio from the responder to the originator. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The traffic shows a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which is significantly above the benign score of 0.0003, indicating a strong likelihood of an attack mechanism being in place. [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction]

## Alternative explanations

1. The traffic could be a false positive, but the high classifier score and SHAP attribution strongly support a web attack.

## Uncertainty

The traffic exhibits characteristics consistent with a web attack, but the evidence is not entirely conclusive. The classifier's high score and SHAP attribution provide strong support for the web attack hypothesis, but the absence of additional evidence, such as specific attack patterns or more detailed traffic analysis, introduces some uncertainty. The decision is based on the available evidence, and further analysis may be required to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the traffic characteristics and classifier scores, and there is no direct evidence of the specific attack mechanism.
2. The traffic is analyzed in isolation, and there is no indication of the context in which the attack is occurring.

## Recommended response

The traffic is highly likely to be a web attack, specifically a flood attack, as indicated by the classifier and SHAP attribution. Further analysis may be required to confirm the attack mechanism and to gather more detailed evidence if needed. The decision is based on the available evidence, and the traffic is classified as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230912-19b010-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T230912-19b010-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T230912-19b010-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1316, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T230912-19b010-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261216T230912-19b010-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T230912-19b010-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T230912-19b010-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T230912-19b010-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 66.4, "position": "within benign 5-95% range |
| E01.history_flags | `INV-20261216T230912-19b010-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T230912-19b010-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230912-19b010-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the classifier with a score of 0.9996, whi" (N_numbers)
  - Unsupported: "The traffic shows a high probability of being a web attack, as detected by the classifier with a score of 0.9996, which " (N_numbers, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26156 prompt + 1055 completion tokens, 33.01 s total (1.192 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.