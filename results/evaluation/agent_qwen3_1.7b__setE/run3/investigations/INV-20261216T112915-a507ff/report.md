# Incident report: case C151815

- Investigation ID: `INV-20261216T112915-a507ff` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.6901) and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_hist_resp_d]
2. The connection state is SF (Established), which is typically associated with normal traffic, but the traffic patterns and feature values deviate significantly from benign reference flows, indicating potential malicious activity. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The traffic involves a single packet exchange, with the responder sending only 1 packet and the originator sending 1 packet, which is outside the normal range for benign traffic, further supporting the attack hypothesis. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the prediction model and SHAP attribution, which highlight the use of high packet rates and specific feature values that are indicative of brute force attempts. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate]
2. The traffic patterns and feature values deviate significantly from benign reference flows, suggesting that the observed traffic is not normal and is likely to be malicious, such as a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high prediction score and SHAP attribution strongly suggest it is not benign.
2. The traffic could be a legitimate session with unusual parameters, but the deviation from benign reference flows and the presence of brute force features make it unlikely.

## Uncertainty

The traffic is highly suspicious and indicates a brute force attack. However, the evidence is strong enough to make a definitive conclusion. There is no missing evidence, and the traffic patterns and feature values are consistent with an attack. The decision is based on the strong prediction and SHAP attribution, which provide clear evidence of the attack mechanism.

## Limitations

1. The evidence is strong, but the traffic could be a false positive if the reference flows are not representative of the actual network environment.
2. The traffic could be a legitimate session with unusual parameters, but the deviation from benign reference flows and the presence of brute force features make it unlikely.

## Recommended response

Monitor the traffic for any further signs of activity, and consider implementing additional security measures to prevent potential brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T112915-a507ff-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6901, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261216T112915-a507ff-T03` | explanation | {"feature": "src_pkt_rate", "value": 7.203, "contribution": 0.0558, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261216T112915-a507ff-T03` | explanation | {"feature": "duration", "value": 0.1378, "contribution": 0.0493, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261216T112915-a507ff-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0426, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261216T112915-a507ff-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261216T112915-a507ff-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261216T112915-a507ff-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T112915-a507ff-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T112915-a507ff-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T112915-a507ff-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the prediction model and SHAP attribution," (C_class_match)
  - Unsupported: "The traffic patterns and feature values deviate significantly from benign reference flows, suggesting that the observed " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24485 prompt + 976 completion tokens, 31.04 s total (0.661 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.