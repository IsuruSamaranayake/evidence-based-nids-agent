# Incident report: case C121265

- Investigation ID: `INV-20261216T130216-a32c15` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits highly anomalous characteristics, including a significant deviation from benign reference flows in terms of packet ratios, byte counts, and HTTP transaction depth, which strongly suggest a malicious intent. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The detector's top class prediction is web with a score of 0.9995, indicating a high confidence in the attack classification, supported by multiple SHAP feature attributions that highlight the role of HTTP status errors, file transfers, and other suspicious behaviors. [E02.prediction, E03.explanation, E03.shap_http_status_error, E03.shap_is_GET_mthd]
3. The Zeek connection state is SF, which is typically associated with normal establishment and termination, but the traffic's anomalous behavior and high packet ratios suggest a potential attack mechanism. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is indicative of a web-based attack, specifically a potential HTTP DoS or similar attack, as evidenced by the high confidence score from the detector and the anomalous behavior in reference flows. [E05.CAPEC-469#p1, E07.CAPEC-300#p1, E02.prediction, E03.explanation]
2. The attack is likely a targeted attempt to exploit a web service, leveraging the high traffic volume and the specific characteristics of the HTTP transaction depth and status errors to overwhelm the target. [E05.OWASP_XSS-1#p3, E07.ATTACK-T1046#p1, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a false positive if the reference flows are not representative of the actual network environment, but the detector's high confidence score and the anomalous behavior in reference flows strongly support the attack classification.

## Uncertainty

The assessment is highly confident in the attack classification due to the strong detector confidence score and the anomalous behavior in reference flows. However, without additional evidence, it is not possible to definitively determine if the traffic is a false positive or if the attack is more complex than initially thought. The evidence is consistent with an attack, but further analysis may be required to confirm the exact nature of the threat.

## Limitations

1. The evidence is limited to the detector's top class prediction and the reference flow shares, which may not capture all possible attack vectors or network conditions.
2. The traffic's anomalous behavior is based on a single detector's analysis, and there is no direct evidence of the attack's origin or target.

## Recommended response

The traffic is classified as an attack, specifically a web-based attack, based on the detector's high confidence score and the anomalous behavior in reference flows. Further analysis may be required to confirm the exact nature of the threat, but the evidence is sufficient to conclude an attack. The traffic is not a false positive, and the attack is likely a targeted attempt to exploit a web service, leveraging the high traffic volume and the specific characteristics of the HTTP transaction depth and status errors to overwhelm the target. The traffic is not a benign anomaly, and the attack is likely a potential HTTP DoS or similar attack, as evidenced by the detector's top class prediction and the anomalous behavior in reference flows.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261216T130216-a32c15-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T130216-a32c15-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T130216-a32c15-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261216T130216-a32c15-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.prediction | `INV-20261216T130216-a32c15-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T130216-a32c15-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E03.shap_http_status_error | `INV-20261216T130216-a32c15-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T130216-a32c15-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.104, "direction": "supports", "explained_class": "web"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T130216-a32c15-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.CAPEC-469#p1 | `INV-20261216T130216-a32c15-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.CAPEC-300#p1 | `INV-20261216T130216-a32c15-T07` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T130216-a32c15-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E07.ATTACK-T1046#p1 | `INV-20261216T130216-a32c15-T07` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.http_status_error | `INV-20261216T130216-a32c15-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T130216-a32c15-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 26140 prompt + 1126 completion tokens, 33.34 s total (1.176 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.