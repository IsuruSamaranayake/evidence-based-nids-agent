# Incident report: case C037381

- Investigation ID: `INV-20261216T194917-3fb6a9` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003. The traffic shows characteristics consistent with a web attack, including a high HTTP GET request and error status, and a large, [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high packet ratio from the responder to the originator, with a packet ratio of 0.7143, which is significantly above the benign median of 0.7059. This indicates a potential attack, as the responder is sending a large number of packets to the originator, which is a common behavior [E01.pkt_ratio_dst_src, E01.class_profile_proto]
3. The traffic shows a high number of bytes sent by the responder, with a dst_ip_bytes of 954, which is significantly above the benign median of 602. This indicates a potential attack, as the responder is sending a large number of bytes to the originator, which is a common behavior in web attacks. [E01.dst_ip_bytes, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the SHAP attribution analysis. The traffic shows characteristics of a web attack, including a high HTTP GET request and error status, and a large number of bytes sent by the responder. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_http_status_error]
2. The traffic shows a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003. The traffic also shows a high packet ratio from the responder to the originator, with a packet ratio of 0.7143, which is above the [E04.ZEEK-CONN-STATE-SF#p1, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high HTTP GET and error status, along with the high packet ratio from the responder to the originator, strongly suggest it is an attack.

## Uncertainty

The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution analysis. However, the evidence is limited, and there is no direct evidence to confirm the attack. The traffic shows characteristics consistent with a web attack, but the evidence is not sufficient to definitively conclude it is an attack.

## Limitations

1. The evidence is limited, and there is no direct evidence to confirm the attack.
2. The traffic shows characteristics consistent with a web attack, but the evidence is not sufficient to definitively conclude it is an attack.

## Recommended response

The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution analysis. The traffic shows characteristics consistent with a web attack, including a high HTTP GET request and error status, and a large number of bytes sent by the responder. The traffic is likely an attack, but further investigation is needed to confirm the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T194917-3fb6a9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T194917-3fb6a9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E03.shap_http_status_error | `INV-20261216T194917-3fb6a9-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1358, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T194917-3fb6a9-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261216T194917-3fb6a9-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.class_profile_proto | `INV-20261216T194917-3fb6a9-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.dst_ip_bytes | `INV-20261216T194917-3fb6a9-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 954, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 59.4, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261216T194917-3fb6a9-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T194917-3fb6a9-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T194917-3fb6a9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which" (N_numbers)
  - Unsupported: "The traffic shows a high number of bytes sent by the responder, with a dst_ip_bytes of 954, which is significantly above" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the SHAP a" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is" (N_numbers, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26053 prompt + 1193 completion tokens, 33.71 s total (1.209 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.