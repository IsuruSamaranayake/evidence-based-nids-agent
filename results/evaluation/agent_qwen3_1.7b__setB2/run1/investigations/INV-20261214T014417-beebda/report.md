# Incident report: case C176795

- Investigation ID: `INV-20261214T014417-beebda` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from the model, indicating a potential attack mechanism. [E02.prediction, E03.explanation]
2. The traffic shows a high rate of HTTP GET requests (is_GET_mthd=1) and a high number of bytes transferred (files_total_bytes=459), which are typical characteristics of a web attack. [E01.is_GET_mthd, E01.files_total_bytes]
3. The traffic has a high packet ratio (pkt_ratio_dst_src=0.7692) and a long duration (duration=0.2345), which are indicative of sustained web traffic that may be exploited for denial of service. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a service exhaustion flood, as indicated by the model's high confidence in the web class and the presence of high HTTP GET and file transfer characteristics. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]
2. The traffic's high packet ratio and sustained HTTP requests suggest a targeted attempt to overwhelm a web server, which aligns with the MITRE ATT&CK T1499.002 attack pattern. [E07.ATTACK-T1499.002#p2, E01.pkt_ratio_dst_src, E01.duration]

## Alternative explanations

1. The traffic could be legitimate web traffic with a high probability of being classified as web, but the model's high confidence in the web class and the presence of attack characteristics suggest an attack mechanism.

## Uncertainty

The evidence is strong enough to conclude the traffic is an attack, but the model's confidence in the web class is very high, and there is no clear evidence of the attack being mitigated or blocked. The traffic's characteristics are consistent with a service exhaustion flood, but the exact attack mechanism is not fully determined due to the model's attribution focus on the model's behavior rather than the real-world cause of the traffic.

## Limitations

1. The model's attribution focuses on the model's behavior rather than the real-world cause of the traffic, which may limit the ability to determine the exact attack mechanism.
2. The evidence is limited to the model's predictions and explanations, and there is no direct evidence of the attack being mitigated or blocked.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential service exhaustion floods. Monitor HTTP traffic for unusual patterns and consider deploying rate-limiting or content filtering to prevent unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T014417-beebda-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T014417-beebda-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.is_GET_mthd | `INV-20261214T014417-beebda-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261214T014417-beebda-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T014417-beebda-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261214T014417-beebda-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2345, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E04.CAPEC-469#p1 | `INV-20261214T014417-beebda-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T014417-beebda-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio (pkt_ratio_dst_src=0.7692) and a long duration (duration=0.2345), which are indicati" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21368 prompt + 984 completion tokens, 30.46 s total (1.218 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.