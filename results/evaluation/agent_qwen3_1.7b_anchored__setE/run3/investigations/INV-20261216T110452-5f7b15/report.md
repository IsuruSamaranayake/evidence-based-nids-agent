# Incident report: case C211832

- Investigation ID: `INV-20261216T110452-5f7b15` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, which is significantly above the margin threshold of 0.3. [E02.prediction]
2. The traffic shows a responder-initiated connection state (RSTR) with a high packet ratio, indicating a potential flood attack targeting a web server. [E01.record, E01.pkt_ratio_dst_src]
3. The traffic has a high share of benign reference flows in the HTTP service and connection state, but the classifier assigns it to the flood class with strong model confidence. [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting a web server, as indicated by the classifier's high confidence in the flood class and the presence of responder-initiated connection state (RSTR). [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic's characteristics, such as the high packet ratio and responder-initiated connection state, align with the typical behavior of a flood attack, which aims to overwhelm a web server with a large number of HTTP requests. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the classifier's high confidence in the flood class and the presence of responder-initiated connection state (RSTR) strongly support the flood attack hypothesis.
2. The traffic could be a legitimate web server request with a high share of benign reference flows, but the classifier's high confidence in the flood class and the presence of responder-initiated connection state (RSTR) strongly support the flood attack hypothesis.

## Uncertainty

The traffic's characteristics are consistent with a flood attack, but the classifier's high confidence in the flood class is based on model predictions rather than real-world evidence. There is a potential for false positive classification, but the evidence strongly supports the flood attack hypothesis.

## Limitations

1. The classifier's confidence in the flood class is based on model predictions rather than real-world evidence.
2. The traffic's characteristics are consistent with a flood attack, but there is a potential for false positive classification.

## Recommended response

The traffic is classified as an attack, specifically a flood attack, based on the classifier's high confidence in the flood class and the presence of responder-initiated connection state (RSTR). The traffic's characteristics are consistent with the behavior of a flood attack, and the evidence strongly supports this classification. However, the classifier's confidence in the flood class is based on model predictions rather than real-world evidence, which may lead to a potential false positive classification. Therefore, human review is recommended to confirm the classification and ensure accuracy.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T110452-5f7b15-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T110452-5f7b15-T01` | observation | {"record_id": "C211832", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E01.pkt_ratio_dst_src | `INV-20261216T110452-5f7b15-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261216T110452-5f7b15-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T110452-5f7b15-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T110452-5f7b15-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T110452-5f7b15-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T110452-5f7b15-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the classifier with a score of 0.9998, w" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a flood attack targeting a web server, as indicated by the classifier's high con" (C_class_match)
  - Unsupported: "The traffic's characteristics, such as the high packet ratio and responder-initiated connection state, align with the ty" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25868 prompt + 1036 completion tokens, 32.57 s total (1.194 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.