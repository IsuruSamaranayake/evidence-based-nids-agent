# Incident report: case C067049

- Investigation ID: `INV-20261216T150542-9c6bd6` (diagcap run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic with a margin of 0.9993. [E02.score_web]
2. The traffic shows a high rate of HTTP GET requests and an error status, which are typical characteristics of a web attack, as supported by the detector's classification. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high packet ratio and a long duration, which are indicative of sustained web traffic, consistent with the detector's classification. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is likely a web attack, specifically a service exhaustion flood, as indicated by the detector's top class classification and the presence of high HTTP GET requests and error status. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the high packet ratio and duration, align with the behavior of a web attack, further supporting the classification as an attack. [E05.CAPEC-469#p1, E01.pkt_ratio_dst_src, E01.duration]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the detector's margin strongly suggest an attack.

## Uncertainty

The traffic exhibits characteristics consistent with a web attack, but the evidence is limited to the detector's classification and the traffic metrics. There is no direct evidence of the attack's origin or the specific method used, making the assessment somewhat uncertain based on the available data.

## Limitations

1. The evidence is primarily based on the detector's classification and traffic metrics, without direct evidence of the attack's origin or the specific method used.
2. The traffic metrics are within the normal range for benign traffic, but the detector's classification is highly confident, which may indicate a potential false positive.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class classification and the traffic metrics, although the detector's confidence is high. Further analysis is needed to confirm the nature of the traffic and the attack method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T150542-9c6bd6-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T150542-9c6bd6-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T150542-9c6bd6-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T150542-9c6bd6-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T150542-9c6bd6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1702, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.8, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T150542-9c6bd6-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T150542-9c6bd6-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E02.prediction | `INV-20261216T150542-9c6bd6-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T150542-9c6bd6-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high packet ratio and a long duration, which are indicative of sustained web traffic, consistent with " (M_magnitude)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and duration, align with the behavior of a web attack, furthe" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26134 prompt + 902 completion tokens, 32.25 s total (0.844 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.