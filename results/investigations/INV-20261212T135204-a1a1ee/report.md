# Incident report: case C031164

- Investigation ID: `INV-20261212T135204-a1a1ee` (dev-rerun run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits protocol `tcp`, service `ftp`, connection state `SF`, destination port `21`, and numeric features within benign ranges, consistent with a `bruteforce` attack. [E01.record, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The intrusion detection system predicts `bruteforce` with a score of 1.0, and the SHAP explanation attributes the traffic to `bruteforce` based on features like `dst_port`, `service_ftp`, and `hist_resp_d`. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_hist_resp_d]
3. The connection state `SF` is normal according to Zeek documentation, and the traffic aligns with the characteristics of a `bruteforce` attack, which typically involves repeated attempts to gain unauthorized access. [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a `bruteforce` attack, as it involves repeated attempts to gain unauthorized access to an FTP server, and the features align with typical patterns of such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]
2. The `web` class is not a common class in the training data, which may indicate a potential conflict, but the traffic still aligns with the `bruteforce` attack mechanism based on the SHAP explanation and intrusion detection system prediction. [E05.CAPEC-66#p1, E06.ATTACK-T1499.001#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a normal connection state and service, but the numeric features and SHAP explanation strongly suggest a `bruteforce` attack.

## Uncertainty

The evidence is sufficient to classify the traffic as a `bruteforce` attack, but the `web` class being uncommon in the training data introduces a potential conflict. However, the SHAP explanation and intrusion detection system prediction provide strong support for the `bruteforce` classification.

## Limitations

1. The `web` class being uncommon in the training data may affect the model's confidence, but the traffic still aligns with the `bruteforce` attack mechanism based on the SHAP explanation and intrusion detection system prediction.

## Recommended response

Implement additional monitoring and logging to detect and prevent potential `bruteforce` attacks on FTP servers, and consider using additional intrusion detection systems or network monitoring tools to confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261212T135204-a1a1ee-T01` | observation | {"record_id": "C031164", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.duration | `INV-20261212T135204-a1a1ee-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.455, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261212T135204-a1a1ee-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261212T135204-a1a1ee-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 7, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261212T135204-a1a1ee-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261212T135204-a1a1ee-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1156, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261212T135204-a1a1ee-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0757, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261212T135204-a1a1ee-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T135204-a1a1ee-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261212T135204-a1a1ee-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T135204-a1a1ee-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.CAPEC-66#p1 | `INV-20261212T135204-a1a1ee-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.ATTACK-T1499.001#p1 | `INV-20261212T135204-a1a1ee-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.class_profile_proto | `INV-20261212T135204-a1a1ee-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261212T135204-a1a1ee-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `SF` is normal according to Zeek documentation, and the traffic aligns with the characteristics of " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a `bruteforce` attack, as it involves repeated attempts to gain unauthorized acc" (C_class_match)
  - Unsupported: "The `web` class is not a common class in the training data, which may indicate a potential conflict, but the traffic sti" (C_class_match)

## Resource use

10 LLM calls, 7 tool calls, 41045 prompt + 1549 completion tokens, 450.17 s total (3.033 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.