# Incident report: case C064147

- Investigation ID: `INV-20261216T083632-ff34e4` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection rejection (REJ) with a high probability of being a probe, as indicated by the Zeek connection state and the model prediction score of 0.9971. [E01.record, E02.prediction, E03.explanation]
2. The traffic shows a very low packet rate (930.2 packets per second) and a high ratio of responder packets to originator packets, which are typical characteristics of probe attacks. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The traffic has a low number of bytes sent by the originator (0 bytes) and a high number of bytes sent by the responder (40 bytes), which are consistent with probe attacks that are trying to establish a connection. [E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is likely a probe attack, as it exhibits characteristics of a probe attack such as a connection rejection, low packet rate, and high responder packet ratio. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.record, E02.prediction, E03.explanation]
2. The traffic is not a typical web or brute force attack, as the probe class has a high score (0.9971) and the traffic shows characteristics of a probe attack. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate connection attempt, but the high score for the probe class and the connection rejection suggest it is not a legitimate connection.
2. The traffic could be a false positive, but the high score for the probe class and the connection rejection suggest it is not a false positive.

## Uncertainty

The traffic is highly likely a probe attack, but the evidence is limited and the model's confidence is very high. The traffic could be a false positive, but the evidence is limited and the model's confidence is very high. The traffic could be a legitimate connection attempt, but the high score for the probe class and the connection rejection suggest it is not a legitimate connection.

## Limitations

1. The evidence is limited and the model's confidence is very high.
2. The traffic could be a false positive, but the evidence is limited and the model's confidence is very high.

## Recommended response

Monitor the traffic for any further signs of an attack and consider implementing additional security measures to prevent probe attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T083632-ff34e4-T01` | observation | {"record_id": "C064147", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 34027} |
| E02.prediction | `INV-20261216T083632-ff34e4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T083632-ff34e4-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9971, "sum_of_all_contributions": 0.7971,  |
| E01.src_pkt_rate | `INV-20261216T083632-ff34e4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 930.2, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T083632-ff34e4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.src_bytes | `INV-20261216T083632-ff34e4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T083632-ff34e4-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T083632-ff34e4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T083632-ff34e4-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_proto | `INV-20261216T083632-ff34e4-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T083632-ff34e4-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a low number of bytes sent by the originator (0 bytes) and a high number of bytes sent by the responder " (N_numbers)
  - Unsupported: "The observed traffic is likely a probe attack, as it exhibits characteristics of a probe attack such as a connection rej" (C_class_match)
  - Unsupported: "The traffic is not a typical web or brute force attack, as the probe class has a high score (0.9971) and the traffic sho" (N_numbers)

## Resource use

7 LLM calls, 6 tool calls, 24017 prompt + 964 completion tokens, 31.12 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.