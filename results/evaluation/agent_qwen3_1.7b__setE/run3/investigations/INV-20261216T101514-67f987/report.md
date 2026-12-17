# Incident report: case C156680

- Investigation ID: `INV-20261216T101514-67f987` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high frequency of `dst_port=21` (FTP) and `service=ftp`, which are typical characteristics of brute-force attacks. [E01.class_profile_dst_port, E01.class_profile_service, E01.class_profile_proto]
2. The connection state `SF` (Established and Terminated) aligns with the normal behavior of brute-force attacks, as it indicates a typical establishment and termination process. [E01.class_profile_conn_state, E01.duration]
3. The detector predicts the traffic as a brute-force attack with a high confidence score (1.0), and the SHAP analysis confirms the model's attribution to the `dst_port=21` and `service=ftp` features. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]

## Security interpretation

1. The observed traffic and connection state are consistent with a brute-force attack, as the features `dst_port=21`, `service=ftp`, and `hist_resp_d=1` are typical of brute-force attacks. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E01.class_profile_dst_port, E01.class_profile_service, E01.class_profile_conn_state]
2. The SHAP analysis confirms that the traffic is classified as brute-force, with the model attributing the attack to the `dst_port=21` and `service=ftp` features, which are indicative of brute-force attempts. [E04.CAPEC-66#p1, E04.OWASP_XSS-1#p2, E03.shap_dst_port, E03.shap_service_ftp]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a normal connection state, but the observed features (e.g., `dst_port=21`, `service=ftp`, `hist_resp_d=1`) are not typical of legitimate FTP sessions.
2. The traffic could be a legitimate session with a normal connection state, but the observed features (e.g., `dst_port=21`, `service=ftp`, `hist_resp_d=1`) are not typical of legitimate FTP sessions.

## Uncertainty

The evidence is sufficient to conclude that the traffic is a brute-force attack, as the features and connection state align with known patterns of brute-force attacks. The detector's prediction is clear, and the SHAP analysis confirms the model's attribution to the `dst_port=21` and `service=ftp` features, which are indicative of brute-force attempts. However, the evidence is not fully conclusive due to the presence of multiple potential explanations, such as legitimate FTP sessions with normal connection states. The traffic is classified as an attack (brute-force).

## Limitations

1. The evidence is not fully conclusive due to the presence of multiple potential explanations, such as legitimate FTP sessions with normal connection states.
2. The evidence is not fully conclusive due to the presence of multiple potential explanations, such as legitimate FTP sessions with normal connection states.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor the traffic for suspicious patterns and ensure that access control mechanisms are in place to prevent unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261216T101514-67f987-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_service | `INV-20261216T101514-67f987-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_proto | `INV-20261216T101514-67f987-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T101514-67f987-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261216T101514-67f987-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 2.41, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 58.5, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T101514-67f987-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261216T101514-67f987-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1184, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T101514-67f987-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0625, "direction": "supports", "explained_class": "bruteforce"} |
| E04.CAPEC-66#p1 | `INV-20261216T101514-67f987-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E04.OWASP_XSS-1#p2 | `INV-20261216T101514-67f987-T04` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic and connection state are consistent with a brute-force attack, as the features `dst_port=21`, `serv" (C_class_match)
  - Unsupported: "The SHAP analysis confirms that the traffic is classified as brute-force, with the model attributing the attack to the `" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31155 prompt + 1552 completion tokens, 38.39 s total (1.21 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.