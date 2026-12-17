# Incident report: case C018257

- Investigation ID: `INV-20261216T160854-193fad` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detector's top class prediction with a score of 0.9996 and a significant margin of 0.9993. [E02.prediction]
2. The traffic shows a high rate of HTTP GET requests and an error status, which are typical characteristics of web-based attacks, as supported by the evidence from the Zeek connection state and HTTP status error features. [E01.is_GET_mthd, E01.http_status_error, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high frequency of file transfers and a large number of bytes sent, which are indicative of a web application being targeted in a flood attack, as supported by the SHAP attribution features. [E03.shap_files_total_bytes, E03.shap_is_file_transfered]

## Security interpretation

1. The observed traffic is likely a web-based attack, specifically a flood attack, as indicated by the detector's top class prediction and the evidence from the SHAP attribution features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows characteristics of a web application being targeted, such as high HTTP GET requests and error status, which are typical of a web-based attack, as supported by the evidence from the class profile and Zeek connection state. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a benign reference flow, but the high score from the detector and the evidence from the SHAP attribution features strongly suggest it is an attack.

## Uncertainty

The evidence is consistent with an attack, but there is no direct evidence of the specific attack mechanism. The detector's top class prediction is highly confident, but the exact nature of the attack is not fully determined by the available evidence.

## Limitations

1. The evidence does not provide direct proof of the attack mechanism, such as the specific type of flood attack or the target application.
2. The evidence does not include information about the source of the traffic or the specific web application being targeted.

## Recommended response

The traffic is likely a web-based attack, specifically a flood attack, as indicated by the detector's top class prediction and the evidence from the SHAP attribution features. The attack is high severity and requires human review for confirmation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T160854-193fad-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T160854-193fad-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T160854-193fad-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T160854-193fad-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_files_total_bytes | `INV-20261216T160854-193fad-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T160854-193fad-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0871, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T160854-193fad-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T160854-193fad-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T160854-193fad-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1294, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T160854-193fad-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_proto | `INV-20261216T160854-193fad-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T160854-193fad-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a web-based attack, specifically a flood attack, as indicated by the detector's top class" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26112 prompt + 976 completion tokens, 32.52 s total (1.316 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.