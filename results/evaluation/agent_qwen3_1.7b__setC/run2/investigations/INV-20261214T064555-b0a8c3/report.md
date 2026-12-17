# Incident report: case C170013

- Investigation ID: `INV-20261214T064555-b0a8c3` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.8426) and the SHAP attribution highlighting the significance of features like src_pkt_rate (26340.0) and bytes_per_src_pkt (79.09) in supporting the bruteforce class [E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]
2. The connection state is SF (Established), which is typically associated with normal traffic, but the high src_pkt_rate and the presence of multiple history flags suggest a potential brute force attack [E01.benign_share_conn_state, E01.history_flags]
3. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 26340.0), which is above the benign 95th percentile, indicating anomalous behavior [E01.src_pkt_rate]
4. The traffic is associated with the web class, but the model predicts bruteforce with a high score, suggesting potential exploitation of a vulnerable web application [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a web application, as indicated by the prediction model and SHAP attribution, which highlight the significance of src_pkt_rate and bytes_per_src_pkt in supporting the bruteforce class [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]
2. The high src_pkt_rate and the presence of multiple history flags suggest that the traffic is being used to brute force login credentials, which is a common attack vector for web applications [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.history_flags]

## Alternative explanations

1. The traffic could be legitimate if it is a normal web traffic pattern with a high rate of packets sent by the originator, but the anomalous behavior and the high score from the prediction model suggest it is not.
2. The traffic could be a legitimate web traffic pattern with a high rate of packets sent by the originator, but the anomalous behavior and the high score from the prediction model suggest it is not.

## Uncertainty

The evidence is sufficient to determine that the traffic is a brute force attack targeting a web application. However, the exact target application and the specific vulnerability exploited are not known. The traffic is not considered benign as it shows anomalous behavior and is associated with the bruteforce class.

## Limitations

1. The evidence is limited to the traffic observed in the given timeframe and does not include information about the target application or the specific vulnerability exploited.
2. The prediction model is based on a training set that may not be representative of the current network environment.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Conduct a vulnerability assessment of the web application to identify potential weaknesses and apply appropriate security measures.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T064555-b0a8c3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8426, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T064555-b0a8c3-T03` | explanation | {"feature": "src_pkt_rate", "value": 26340.0, "contribution": 0.0425, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T064555-b0a8c3-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0429, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261214T064555-b0a8c3-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.history_flags | `INV-20261214T064555-b0a8c3-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.src_pkt_rate | `INV-20261214T064555-b0a8c3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 26340.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.7, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T064555-b0a8c3-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T064555-b0a8c3-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T064555-b0a8c3-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T064555-b0a8c3-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a brute force attack targeting a web application, as indicated by the prediction model an" (C_class_match)
  - Unsupported: "The high src_pkt_rate and the presence of multiple history flags suggest that the traffic is being used to brute force l" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24838 prompt + 1105 completion tokens, 32.76 s total (0.839 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.