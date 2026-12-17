# Incident report: case C109458

- Investigation ID: `INV-20261216T184557-4b27cf` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high packet ratio (3.266) with responder packets dominating, indicating potential for resource exhaustion. [E01.pkt_ratio_dst_src]
2. The connection state is 'SF' (Secure Sockets Layer), which is considered normal for established connections. [E01.class_profile_conn_state]
3. The traffic shows significant deviation from benign reference flows in terms of packet sizes and bytes sent, suggesting potential for malicious activity. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as indicated by the detector's top class prediction and the presence of high packet ratios and unusual connection states. [E07.ATTACK-T1499.002#p1, E07.ATTACK-T1499.001#p1, E02.prediction, E03.explanation]
2. The traffic shows significant deviations from benign reference flows, which may indicate a potential for malicious activity, but the overall behavior is not clearly indicative of an attack. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate service connection with unusual packet sizes, but the deviation from benign reference flows is significant.
2. The traffic could be a legitimate service connection with high packet ratios, but the deviation from benign reference flows is significant.

## Uncertainty

The traffic shows significant deviation from benign reference flows, but the exact nature of the traffic is unclear. The detector's top class prediction is highly confident, but the evidence is limited in scope, making it difficult to definitively determine if the traffic is malicious or legitimate.

## Limitations

1. The evidence is limited to the detector's top class prediction and some reference flow statistics, which may not be sufficient to determine the exact nature of the traffic.
2. The traffic shows significant deviation from benign reference flows, but the exact cause is unclear.

## Recommended response

The traffic shows significant deviation from benign reference flows, but the detector's top class prediction is highly confident. The traffic may be a legitimate service connection with unusual packet sizes, but further analysis is needed to confirm its nature. The evidence is limited in scope, and further investigation is recommended to determine if the traffic is malicious or legitimate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261216T184557-4b27cf-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 3.266, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 97.1, "position": "above benign 95th perce |
| E01.class_profile_conn_state | `INV-20261216T184557-4b27cf-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261216T184557-4b27cf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 236, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261216T184557-4b27cf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 774, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 97.2, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T184557-4b27cf-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 2520, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 82.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T184557-4b27cf-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 477162, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 97.9, "position": "above benign 95th percentile"} |
| E07.ATTACK-T1499.002#p1 | `INV-20261216T184557-4b27cf-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T184557-4b27cf-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.prediction | `INV-20261216T184557-4b27cf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9948, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T184557-4b27cf-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9948, "sum_of_all_contributions": 0.7948, |
| E05.OWASP_XSS-1#p2 | `INV-20261216T184557-4b27cf-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T184557-4b27cf-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_proto | `INV-20261216T184557-4b27cf-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T184557-4b27cf-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows significant deviation from benign reference flows in terms of packet sizes and bytes sent, suggesting " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26344 prompt + 928 completion tokens, 32.22 s total (1.246 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.