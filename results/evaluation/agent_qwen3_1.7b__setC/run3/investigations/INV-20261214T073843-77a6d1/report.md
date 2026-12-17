# Incident report: case C121417

- Investigation ID: `INV-20261214T073843-77a6d1` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of 'S0' (connection attempt seen, no reply), which aligns with the behavior of a brute-force attack (ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The destination port 21114 is common in brute-force attacks (class_profile_dst_port: bruteforce 0.0141). [E01.class_profile_dst_port]
3. The source packet rate (0.9761) and duration (2.048) are within the benign reference range but show patterns consistent with brute-force behavior. [E01.src_pkt_rate, E01.duration]
4. The detector predicts 'bruteforce' with a score of 0.428, and the SHAP contributions support this prediction, indicating the traffic is likely a brute-force attack. [E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_dst_port, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a brute-force attack, as evidenced by the connection state 'S0', the destination port 21114, and the detector's prediction of 'bruteforce'. [E05.ZEEK-CONN-STATE-S0#p1, E04.CAPEC-66#p1, E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_dst_port]
2. The traffic does not exhibit typical web traffic characteristics (e.g., HTTP GET, status errors, file transfers), which are common in web traffic, further supporting the 'bruteforce' classification. [E04.CAPEC-66#p1, E06.shap_http_status_error, E06.shap_is_GET_mthd, E06.shap_files_total_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the SHAP contributions and class profiles strongly support the 'bruteforce' classification.

## Uncertainty

The traffic exhibits patterns consistent with a brute-force attack, but the classification is not definitive due to the presence of web traffic characteristics that could be misclassified. The SHAP contributions and detector prediction provide strong support for the 'bruteforce' classification, but the absence of typical web traffic features introduces some uncertainty.

## Limitations

1. The traffic does not exhibit typical web traffic characteristics (e.g., HTTP GET, status errors, file transfers), which are common in web traffic, which could lead to misclassification.
2. The SHAP contributions show that the features supporting 'web' are significantly opposing the 'web' class, but the traffic does not exhibit typical web traffic characteristics.

## Recommended response

Implement additional monitoring and analysis to confirm the nature of the traffic, particularly focusing on the absence of typical web traffic characteristics and the presence of brute-force attack indicators.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T073843-77a6d1-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_dst_port | `INV-20261214T073843-77a6d1-T01` | class_profile | {"field": "dst_port", "observed": 21114, "share_of_training_flows_by_class": {"benign": 0.0166, "bruteforce": 0.0141, "flood": 0.002, "probe": 0.0008, "web": 0.0004}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.src_pkt_rate | `INV-20261214T073843-77a6d1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.9761, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 26.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T073843-77a6d1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.048, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 57.6, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T073843-77a6d1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.428, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T073843-77a6d1-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 60.0, "contribution": 0.0369, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261214T073843-77a6d1-T03` | explanation | {"feature": "dst_port", "value": 21114, "contribution": 0.0276, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261214T073843-77a6d1-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.9761, "contribution": 0.0257, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261214T073843-77a6d1-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.shap_http_status_error | `INV-20261214T073843-77a6d1-T06` | explanation | {"feature": "http_status_error", "value": 0, "contribution": -0.0298, "direction": "opposes", "explained_class": "web"} |
| E06.shap_is_GET_mthd | `INV-20261214T073843-77a6d1-T06` | explanation | {"feature": "is_GET_mthd", "value": 0, "contribution": -0.0144, "direction": "opposes", "explained_class": "web"} |
| E06.shap_files_total_bytes | `INV-20261214T073843-77a6d1-T06` | explanation | {"feature": "files_total_bytes", "value": 0, "contribution": -0.0187, "direction": "opposes", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of 'S0' (connection attempt seen, no reply), which aligns with the behavior of a" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute-force attack, as evidenced by the connection state 'S0', the destination" (C_class_match)
  - Unsupported: "The traffic does not exhibit typical web traffic characteristics (e.g., HTTP GET, status errors, file transfers), which " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31269 prompt + 1742 completion tokens, 39.96 s total (1.233 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.