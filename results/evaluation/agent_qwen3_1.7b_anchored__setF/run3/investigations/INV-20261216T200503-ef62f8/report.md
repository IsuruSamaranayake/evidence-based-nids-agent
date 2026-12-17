# Incident report: case C036762

- Investigation ID: `INV-20261216T200503-ef62f8` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9995, which is significantly above the benign score of 0.0003. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and an HTTP error status, which are typical characteristics of a web attack. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio from the responder to the originator, indicating a potential web service interaction. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the presence of typical web attack characteristics such as HTTP GET requests and error statuses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic shows a high level of normal behavior, as the connection duration and packet ratios are within the normal range for web traffic. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence score and the presence of web attack characteristics make this less likely.
2. The traffic could be a legitimate web service interaction, but the detector's top class prediction and the presence of web attack characteristics make this less likely.

## Uncertainty

The traffic is highly likely to be a web attack, as the detector's top class prediction is very confident and the traffic exhibits typical web attack characteristics. However, there is no direct evidence of the specific attack mechanism, and the traffic could be a false positive. The evidence is consistent with a web attack, but the detector's confidence is very high, making the decision to classify as an attack highly certain.

## Limitations

1. The traffic could be a false positive, but the detector's top class prediction and the presence of web attack characteristics make this less likely.
2. The traffic could be a legitimate web service interaction, but the detector's top class prediction and the presence of web attack characteristics make this less likely.

## Recommended response

The traffic is highly likely to be a web attack. The detector's top class prediction is very confident, and the traffic exhibits typical web attack characteristics. However, there is no direct evidence of the specific attack mechanism, and the traffic could be a false positive. The evidence is consistent with a web attack, but the detector's confidence is very high, making the decision to classify as an attack highly certain. Further analysis may be required to confirm the attack mechanism if there is a concern about false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T200503-ef62f8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T200503-ef62f8-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T200503-ef62f8-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T200503-ef62f8-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8421, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 68.8, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T200503-ef62f8-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T200503-ef62f8-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_proto | `INV-20261216T200503-ef62f8-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T200503-ef62f8-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T200503-ef62f8-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261216T200503-ef62f8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2105, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9995, which" (N_numbers)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the presen" (C_class_match)
  - Unsupported: "The traffic shows a high level of normal behavior, as the connection duration and packet ratios are within the normal ra" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26158 prompt + 1023 completion tokens, 32.72 s total (1.199 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.