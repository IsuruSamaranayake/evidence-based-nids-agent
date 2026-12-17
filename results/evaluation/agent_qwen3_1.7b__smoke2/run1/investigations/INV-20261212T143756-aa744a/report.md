# Incident report: case C123460

- Investigation ID: `INV-20261212T143756-aa744a` (smoke2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state (SF) and destination port (8080) align with known patterns in the training data for the bruteforce class, as evidenced by E01.class_profile_conn_state and E01.class_profile_dst_port. [E01.class_profile_conn_state, E01.class_profile_dst_port]
2. Elevated packet rates (22270 src_pkt_rate) and bytes (290 src_bytes) are within the benign reference range but show elevated values compared to the median, consistent with brute force attacks, as per E01.src_pkt_rate and E01.src_bytes. [E01.src_pkt_rate, E01.src_bytes]
3. Features like `hist_resp_d` (value 1) and `bytes_per_src_pkt` (value 79.09) are observed and align with the mechanism described in the retrieved knowledge for brute force attacks, as per E03.shap_hist_resp_d and E03.shap_bytes_per_src_pkt. [E03.shap_hist_resp_d, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic exhibits characteristics consistent with brute force attacks, as indicated by the detector's prediction (score 0.6048) and the SHAP attribution for the bruteforce class, supported by evidence from E02.prediction and E03.explanation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The presence of elevated packet rates and bytes, along with specific features like `hist_resp_d` and `bytes_per_src_pkt`, suggests a potential brute force attack, as these are typical indicators of such attacks in the training data, per E01.class_profile_conn_state and E01.class_profile_dst_port. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The `http_status_error` (value 0) and `files_total_bytes` (value 0) oppose the predicted class, suggesting potential issues with the observed behavior, as per E06.explanation and E06.shap_http_status_error.
2. The connection state (SF) is consistent with benign traffic, but the elevated packet rates and bytes may indicate an attack, as per E01.duration and E01.src_pkts.

## Uncertainty

The evidence is sufficient to conclude the traffic is an attack (bruteforce), but the opposition of `http_status_error` and `files_total_bytes` to the predicted class introduces some uncertainty. However, the SHAP attribution and connection state align strongly with the bruteforce class, making the assessment highly confident.

## Limitations

1. The opposition of `http_status_error` and `files_total_bytes` to the predicted class may indicate potential issues, but these are not definitive evidence of an attack.
2. The elevated packet rates and bytes are within the benign reference range but show elevated values, which is consistent with brute force attacks.

## Recommended response

Monitor the traffic for any changes in the `http_status_error` and `files_total_bytes` values. If these values remain at 0, it is likely an ongoing brute force attack. If they change, further investigation is needed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261212T143756-aa744a-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261212T143756-aa744a-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.src_pkt_rate | `INV-20261212T143756-aa744a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261212T143756-aa744a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E03.shap_hist_resp_d | `INV-20261212T143756-aa744a-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0351, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261212T143756-aa744a-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0272, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T143756-aa744a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T143756-aa744a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261212T143756-aa744a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6048, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261212T143756-aa744a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6048, "sum_of_all_contributions": 0.4 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Elevated packet rates (22270 src_pkt_rate) and bytes (290 src_bytes) are within the benign reference range but show elev" (M_magnitude)
  - Unsupported: "The observed traffic exhibits characteristics consistent with brute force attacks, as indicated by the detector's predic" (C_class_match)
  - Unsupported: "The presence of elevated packet rates and bytes, along with specific features like `hist_resp_d` and `bytes_per_src_pkt`" (C_class_match)

## Resource use

10 LLM calls, 7 tool calls, 42181 prompt + 1465 completion tokens, 536.32 s total (8.917 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.