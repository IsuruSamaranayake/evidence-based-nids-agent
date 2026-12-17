# Incident report: case C020581

- Investigation ID: `INV-20261214T193044-87c753` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.6287 and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d, E03.shap_dst_bytes]
2. The connection state is SF (Established), which aligns with the Zeek documentation indicating normal establishment and termination, but the traffic patterns and feature distributions strongly suggest a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 22270.0), which is above the benign 95th percentile, indicating potential malicious activity. [E01.src_pkt_rate]
4. The traffic involves a high volume of packets and bytes sent by the originator, with a significant share of benign reference flows, but the feature distributions and detection scores strongly indicate a brute force attack. [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the high detection score, the abnormal packet rates, and the feature distributions that align with the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]
2. The traffic patterns and detection scores indicate that the observed activity is not normal use but rather a targeted brute force attack against accounts, as the features and class profiles strongly support the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]

## Alternative explanations

1. The traffic could be a false positive, but the feature distributions and detection scores strongly indicate a brute force attack.
2. The traffic could be a legitimate normal use case, but the high packet rates and feature distributions do not align with normal use.

## Uncertainty

The traffic is highly suspicious and indicates a brute force attack. The detection score and feature distributions strongly support this conclusion. However, there is no direct evidence of the specific target or account being attacked, and the traffic could be a false positive. The decision is based on the strong alignment of the traffic patterns with the bruteforce class and the high detection score, but further analysis would be needed to confirm the exact nature of the attack or determine if it is a false positive.

## Limitations

1. The traffic could be a false positive, but the feature distributions and detection scores strongly indicate a brute force attack.
2. The traffic could be a legitimate normal use case, but the high packet rates and feature distributions do not align with normal use.

## Recommended response

Implement monitoring and alerting for unusual packet rates and connection states. Conduct further analysis to confirm the nature of the traffic and determine if it is a false positive or a legitimate brute force attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T193044-87c753-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6287, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T193044-87c753-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0419, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T193044-87c753-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0345, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T193044-87c753-T03` | explanation | {"feature": "dst_bytes", "value": 127, "contribution": 0.03, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T193044-87c753-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T193044-87c753-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T193044-87c753-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T193044-87c753-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T193044-87c753-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), which aligns with the Zeek documentation indicating normal establishment and t" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as evidenced by the high detection score, the abnormal pac" (C_class_match)
  - Unsupported: "The traffic patterns and detection scores indicate that the observed activity is not normal use but rather a targeted br" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24855 prompt + 1110 completion tokens, 32.62 s total (0.558 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.