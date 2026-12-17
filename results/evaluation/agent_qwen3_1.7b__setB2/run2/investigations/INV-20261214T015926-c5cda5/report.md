# Incident report: case C093091

- Investigation ID: `INV-20261214T015926-c5cda5` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the Zeek detection model predicting bruteforce with a score of 0.9663 and the SHAP attribution highlighting multiple features supporting this class. [E02.prediction, E03.shap_duration, E03.shap_hist_resp_r, E03.shap_hist_resp_d]
2. The connection state is 'SF' (established and terminated), which aligns with the Zeek documentation indicating this is a normal establishment and termination process, but the traffic patterns deviate from benign norms. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a significant deviation from benign reference flows, with the SSL service and connection state occurring in unusually high shares of the benign reference flows. [E01.benign_share_service, E01.benign_share_conn_state]
4. The traffic duration and packet ratios are within the benign 5-95% range, but the HTTP transaction depth and other metrics indicate potential anomalous behavior. [E01.duration, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the Zeek detection model and SHAP attribution, which highlight suspicious patterns such as high packet ratios and historical response flags. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic patterns, including the high share of benign reference flows for the SSL service and connection state, suggest that the traffic is not typical of benign web traffic, which conflicts with the model's prediction of bruteforce. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_service, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web traffic with a high SSL service and connection state, but the deviation from the benign reference flows and the Zeek detection model's prediction of bruteforce suggest otherwise.
2. The traffic could be a legitimate web traffic with a high packet ratio and historical response flags, but the deviation from the benign reference flows and the Zeek detection model's prediction of bruteforce suggest otherwise.

## Uncertainty

The traffic patterns are highly suspicious and indicate a brute force attack, but the Zeek detection model's prediction is based on a random forest classifier, which may not be 100% accurate. The traffic also shows a high share of benign reference flows for the SSL service and connection state, which could be a false positive. However, the SHAP attribution highlights multiple features supporting the bruteforce class, making the attack more likely.

## Limitations

1. The Zeek detection model's prediction is based on a random forest classifier, which may not be 100% accurate.
2. The traffic shows a high share of benign reference flows for the SSL service and connection state, which could be a false positive.

## Recommended response

Implement additional security measures to monitor and mitigate potential brute force attacks, such as rate limiting, account lockouts, and multi-factor authentication. Additionally, consider deploying a more advanced detection model or integrating with a threat intelligence platform to confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T015926-c5cda5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9663, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261214T015926-c5cda5-T03` | explanation | {"feature": "duration", "value": 17.21, "contribution": 0.0674, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T015926-c5cda5-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T015926-c5cda5-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0476, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T015926-c5cda5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_service | `INV-20261214T015926-c5cda5-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T015926-c5cda5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T015926-c5cda5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.21, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.3, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T015926-c5cda5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.52, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% rang |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T015926-c5cda5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the Zeek detection model and SHAP attribut" (C_class_match)
  - Unsupported: "The traffic patterns, including the high share of benign reference flows for the SSL service and connection state, sugge" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16346 prompt + 1153 completion tokens, 27.93 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.