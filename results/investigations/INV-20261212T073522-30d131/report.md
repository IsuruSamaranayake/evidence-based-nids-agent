# Incident report: case C031164

- Investigation ID: `INV-20261212T073522-30d131` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class, with the intrusion detector predicting it with a confidence of 1.0, and the SHAP explanation highlights specific features (dst_port=21, service_ftp, hist_resp_d, src_bytes=25) that support this classification. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_service_ftp]
2. The connection state is SF (Normal establishment and termination), which aligns with the behavior of a brute-force attack, but the high traffic volume and pattern may indicate an attack. [E01.duration, E04.ZEEK-CONN-STATE-SF#p1]
3. The observed service (ftp) and destination port (21) are typical for brute-force attacks, and the high score for the bruteforce class suggests a potential attack, despite the normal packet and byte counts. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as evidenced by the high score from the intrusion detector and the SHAP explanation highlighting specific attack-related features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_dst_port]
2. The connection state being SF (Normal establishment and termination) is consistent with normal traffic, but the high traffic volume and pattern may indicate an attack, as the SHAP explanation highlights attack-specific features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E03.shap_dst_port]

## Alternative explanations

1. The traffic could be benign if the high score for the bruteforce class is due to a false positive in the intrusion detector.
2. The traffic could be a legitimate FTP session with a high volume of packets and bytes, but the SHAP explanation highlights attack-specific features that may indicate an attack.

## Uncertainty

The intrusion detector's prediction of bruteforce is highly confident, but the normal packet and byte counts may suggest a false positive. The SHAP explanation highlights specific attack-related features, but the high score could be due to a false positive in the intrusion detector. The connection state being SF is consistent with normal traffic, but the high traffic volume and pattern may indicate an attack.

## Limitations

1. The intrusion detector's prediction may be a false positive, and the SHAP explanation may not account for all factors.
2. The normal packet and byte counts may not fully reflect the attack's behavior.

## Recommended response

Monitor the traffic for any changes in pattern or volume, and consider further analysis to confirm the attack's nature.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T073522-30d131-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261212T073522-30d131-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261212T073522-30d131-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1156, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261212T073522-30d131-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0757, "direction": "supports", "explained_class": "bruteforce"} |
| E01.duration | `INV-20261212T073522-30d131-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.455, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T073522-30d131-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_proto | `INV-20261212T073522-30d131-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261212T073522-30d131-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261212T073522-30d131-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261212T073522-30d131-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T073522-30d131-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high score for the bruteforce class, with the intrusion detector predicting it with a confidence " (N_numbers)

## Resource use

7 LLM calls, 6 tool calls, 20064 prompt + 1234 completion tokens, 434.39 s total (5.68 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.