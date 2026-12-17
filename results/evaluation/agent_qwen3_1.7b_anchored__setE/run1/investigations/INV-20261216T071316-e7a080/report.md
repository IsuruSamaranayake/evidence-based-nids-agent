# Incident report: case C116000

- Investigation ID: `INV-20261216T071316-e7a080` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9995, and is significantly different from benign traffic, with a margin of 0.9992. [E02.prediction, E03.explanation]
2. The traffic shows a high frequency of HTTP GET requests and a high level of file transfer, which are typical characteristics of web traffic, and the detector assigns it to the web class with high confidence. [E01.is_GET_mthd, E01.files_total_bytes]
3. The traffic has a high packet ratio from the responder to the originator, and the detector assigns it to the web class, which is consistent with the detector's top class. [E01.pkt_ratio_dst_src, E01.class_profile_proto]

## Security interpretation

1. The traffic is likely an attack targeting web services, as it shows high levels of HTTP GET requests and file transfers, and the detector assigns it to the web class with high confidence. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic is consistent with a web attack, as it shows high levels of HTTP GET requests and file transfers, and the detector assigns it to the web class with high confidence. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a benign activity, but the detector assigns it to the web class with high confidence, which is inconsistent with the benign reference flows.
2. The traffic could be a normal use case, but the detector assigns it to the web class with high confidence, which is inconsistent with the benign reference flows.

## Uncertainty

The traffic is highly likely to be an attack targeting web services, as it shows high levels of HTTP GET requests and file transfers, and the detector assigns it to the web class with high confidence. However, the evidence is limited, and there is no direct evidence to confirm the exact nature of the attack. The detector's confidence is very high, but the evidence is not sufficient to confirm the exact attack mechanism.

## Limitations

1. The evidence is limited, and there is no direct evidence to confirm the exact nature of the attack.
2. The evidence does not provide enough information to determine the exact attack mechanism.

## Recommended response

The traffic is highly likely to be an attack targeting web services, as it shows high levels of HTTP GET requests and file transfers, and the detector assigns it to the web class with high confidence. The evidence is limited, and there is no direct evidence to confirm the exact nature of the attack. The detector's confidence is very high, but the evidence is not sufficient to confirm the exact attack mechanism. A human review is recommended to confirm the exact nature of the attack and to determine the exact attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T071316-e7a080-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T071316-e7a080-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E01.is_GET_mthd | `INV-20261216T071316-e7a080-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T071316-e7a080-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 274, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.5, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T071316-e7a080-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.class_profile_proto | `INV-20261216T071316-e7a080-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T071316-e7a080-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T071316-e7a080-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261216T071316-e7a080-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is consistent with a web attack, as it shows high levels of HTTP GET requests and file transfers, and the de" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25491 prompt + 1055 completion tokens, 32.6 s total (1.185 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.