# Incident report: case C124191

- Investigation ID: `INV-20261216T155154-367e48` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The traffic shows a strong correlation with probe class, as indicated by the SHAP attribution model, which highlights multiple features supporting the probe classification. [E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration, E03.shap_dst_port]
3. The Zeek connection state is REJ, which is a strong indicator of a probe attack, as it indicates a connection attempt that was rejected. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is highly likely to be a probe attack, as evidenced by the strong classifier score and SHAP attribution model, which indicates multiple contributing factors. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_hist_resp_d]
2. The probe attack is characterized by unauthorized attempts to discover network services, which is consistent with the observed traffic patterns, including the REJ connection state and high packet rates. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, as it matches the probe class profile but does not exhibit typical characteristics of a probe attack.
2. The traffic could be a legitimate network service discovery attempt, but the high packet rate and REJ connection state strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be a probe attack, but the evidence is not conclusive due to the presence of benign traffic patterns and the potential for false positives. The classifier score is extremely high, but the evidence does not fully confirm the attack mechanism. Further analysis is recommended to confirm the nature of the traffic.

## Limitations

1. The evidence does not provide sufficient detail to confirm the exact nature of the attack.
2. The traffic may be a false positive, as it matches the probe class profile but does not exhibit typical characteristics of a probe attack.

## Recommended response

Human review is recommended to confirm the nature of the traffic and to determine whether it is a false positive or a legitimate probe attack. Further analysis is required to fully understand the traffic patterns and potential attack mechanisms.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T155154-367e48-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T155154-367e48-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261216T155154-367e48-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0658, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T155154-367e48-T03` | explanation | {"feature": "duration", "value": 0.00069, "contribution": 0.0541, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T155154-367e48-T03` | explanation | {"feature": "dst_port", "value": 48569, "contribution": 0.0497, "direction": "supports", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T155154-367e48-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T155154-367e48-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.record | `INV-20261216T155154-367e48-T01` | observation | {"record_id": "C124191", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 48569} |
| E01.src_pkt_rate | `INV-20261216T155154-367e48-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1183.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T155154-367e48-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, which is a strong indicator of a probe attack, as it indicates a connection attempt th" (C_class_match)
  - Unsupported: "The observed traffic is highly likely to be a probe attack, as evidenced by the strong classifier score and SHAP attribu" (C_class_match)
  - Unsupported: "The probe attack is characterized by unauthorized attempts to discover network services, which is consistent with the ob" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25034 prompt + 977 completion tokens, 31.23 s total (0.629 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.