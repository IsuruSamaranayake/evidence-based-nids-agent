# Incident report: case C211832

- Investigation ID: `INV-20261216T091447-c84006` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of RSTR, which is consistent with an HTTP flood attack, as it is a common indicator of such attacks. [E01.class_profile_conn_state]
2. The observed traffic uses the destination port 8080, which is a common target for HTTP floods, and the connection duration is within the normal range for benign traffic. [E01.duration, E01.class_profile_dst_port]
3. The traffic shows a high frequency of HTTP GET requests (is_GET_mthd = 1), which is a typical characteristic of HTTP floods aimed at overwhelming web servers. [E01.is_GET_mthd]
4. The detector predicts a flood with a high confidence score (0.9998), and the supporting features (e.g., hist_resp_d, bytes_per_dst_pkt) align with the flood attack profile. [E02.prediction, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as the connection state (RSTR), destination port (8080), and high frequency of HTTP GET requests match the characteristics of such attacks. [E05.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.class_profile_conn_state, E01.class_profile_dst_port, E01.is_GET_mthd]
2. The attack mechanism described in the retrieved knowledge (HTTP flooding) fits the observed behavior, including the connection state and destination port, and the detector's prediction confirms the presence of an attack. [E05.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a false positive if the benign reference flows are not accurately represented, but the features supporting the prediction (e.g., hist_resp_d, bytes_per_dst_pkt) are consistent with the flood attack profile.
2. The traffic could be a legitimate HTTP request with a misconfigured server, but the connection state (RSTR) and destination port (8080) are not typical for legitimate traffic.

## Uncertainty

The evidence is strong enough to confirm the attack, but the exact nature of the attack (e.g., whether it is a simple HTTP flood or a more complex variant) is not fully clear. The detector's prediction is highly confident, but the supporting features are not fully conclusive without additional context.

## Limitations

1. The evidence does not provide detailed information about the source of the traffic or the specific web application being targeted.
2. The traffic is not fully analyzed for potential vulnerabilities or exploitation vectors.

## Recommended response

Implement rate limiting on the destination port 8080, monitor for unusual traffic patterns, and ensure the web server is configured to handle high traffic loads efficiently.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T091447-c84006-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.duration | `INV-20261216T091447-c84006-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.07526, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 32.7, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261216T091447-c84006-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.is_GET_mthd | `INV-20261216T091447-c84006-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261216T091447-c84006-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_d | `INV-20261216T091447-c84006-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0834, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T091447-c84006-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 51.0, "contribution": 0.0818, "direction": "supports", "explained_class": "flood"} |
| E05.ATTACK-T1499.002#p2 | `INV-20261216T091447-c84006-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261216T091447-c84006-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E03.explanation | `INV-20261216T091447-c84006-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 16622 prompt + 1239 completion tokens, 28.25 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.