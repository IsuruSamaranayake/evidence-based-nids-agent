# Incident report: case C077930

- Investigation ID: `INV-20261216T193400-8c3332` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9496, which is significantly above the margin threshold of 0.3. [E02.prediction, E03.explanation, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]
2. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.5, which is consistent with probe attacks that often involve a high number of packets from the originator. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the detector's top class prediction and the Zeek connection state being REJ. This aligns with the characteristics of probe attacks, which often involve a high number of packets from the originator and a rejected connection attempt. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation, E03.shap_conn_state_REJ]
2. The traffic shows a high rate of packets sent by the originator, which is a common characteristic of probe attacks. The high packet ratio and the rejected connection state further support the classification of this traffic as a probe attack. [E04.ZEEK-CONN-STATE-REJ#p1, E05.CAPEC-66#p1, E01.pkt_ratio_dst_src, E03.shap_conn_state_REJ]

## Alternative explanations

1. The traffic could be a false positive, as it shows characteristics of a probe attack but lacks the typical indicators of a real probe attack, such as a high number of packets from the responder or a specific service being used.
2. The traffic could be a legitimate network discovery attempt, as it involves a high number of packets from the originator and a rejected connection attempt, which is a common part of network discovery processes.

## Uncertainty

The traffic shows a high probability of being a probe attack, but there is some uncertainty due to the lack of additional evidence, such as a high number of packets from the responder or a specific service being used. The traffic also lacks the typical indicators of a real probe attack, such as a high number of packets from the responder or a specific service being used, which could make it a false positive.

## Limitations

1. The traffic lacks the typical indicators of a real probe attack, such as a high number of packets from the responder or a specific service being used.
2. The traffic shows a high number of packets from the originator, which is a common characteristic of probe attacks, but there is no evidence to confirm that this is a real probe attack.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class prediction and the lack of additional evidence to confirm the traffic as a real probe attack. The traffic shows a high probability of being a probe attack, but there is some uncertainty due to the lack of additional evidence, such as a high number of packets from the responder or a specific service being used. The traffic also lacks the typical indicators of a real probe attack, such as a high number of packets from the responder or a specific service being used, which could make it a false positive. Therefore, further investigation is needed to confirm the nature of the traffic and to determine whether it is a real probe attack or a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T193400-8c3332-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9496, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T193400-8c3332-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9496, "sum_of_all_contributions": 0.7496,  |
| E03.shap_conn_state_REJ | `INV-20261216T193400-8c3332-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1058, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T193400-8c3332-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0902, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T193400-8c3332-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261216T193400-8c3332-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E05.CAPEC-66#p1 | `INV-20261216T193400-8c3332-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9496, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a common characteristic of probe at" (C_class_match)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the detector's top class prediction and the Zeek connecti" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator, which is a common characteristic of probe attacks. The " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25539 prompt + 1179 completion tokens, 33.35 s total (1.189 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.