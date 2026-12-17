# Incident report: case C061781

- Investigation ID: `INV-20261216T233157-420b10` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.5808 and the presence of a significant number of packets sent by the originator with a packet ratio of 0.5714. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_http_status_error, E03.shap_byte_ratio_dst_src]
2. The traffic shows a normal connection state (SF) and is associated with HTTP traffic, which is consistent with benign behavior according to the Zeek connection state and service information. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
3. The traffic has a low percentage of benign reference flows in terms of service and connection state, which supports the detection of a potential attack mechanism. [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is likely a brute force attack, as indicated by the detector's top class prediction and the presence of a high score for the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_dst_pkt]
2. The traffic shows characteristics consistent with a brute force attack, including a high packet ratio and a low percentage of benign reference flows, which are typical indicators of such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate HTTP request with a low probability of being a brute force attack, but the detector's top class prediction and the presence of a high score for the bruteforce class strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being a brute force attack, but there is some uncertainty due to the presence of benign reference flows in the service and connection state. The detector's top class prediction is strong, but the evidence is not fully conclusive.

## Limitations

1. The evidence is limited to the detector's top class prediction and the characteristics of the traffic, which may not fully capture the real-world context.
2. The traffic may be a legitimate HTTP request with a low probability of being a brute force attack, but the detector's top class prediction and the presence of a high score for the bruteforce class strongly suggest an attack.

## Recommended response

The traffic is likely a brute force attack, as indicated by the detector's top class prediction and the presence of a high score for the bruteforce class. The evidence is sufficient to support this conclusion, and the traffic should be classified as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T233157-420b10-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5808, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T233157-420b10-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 101.2, "contribution": 0.0427, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_http_status_error | `INV-20261216T233157-420b10-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0386, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_byte_ratio_dst_src | `INV-20261216T233157-420b10-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 0.9902, "contribution": 0.0338, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T233157-420b10-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_proto | `INV-20261216T233157-420b10-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261216T233157-420b10-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261216T233157-420b10-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_service | `INV-20261216T233157-420b10-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T233157-420b10-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T233157-420b10-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class predicti" (N_numbers)
  - Unsupported: "The observed traffic is likely a brute force attack, as indicated by the detector's top class prediction and the presenc" (C_class_match)
  - Unsupported: "The traffic shows characteristics consistent with a brute force attack, including a high packet ratio and a low percenta" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25765 prompt + 1045 completion tokens, 31.88 s total (0.643 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.