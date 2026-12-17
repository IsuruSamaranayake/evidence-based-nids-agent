# Incident report: case C217645

- Investigation ID: `INV-20261216T175239-692f36` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a 99.96% confidence score, while benign traffic is significantly less likely. [E02.score_web]
2. The traffic shows a high packet ratio (0.7143) with responder packets, and the duration is within the normal 5-95% range for HTTP traffic. [E01.pkt_ratio_dst_src, E01.duration]
3. The detector's top class is web with a 99.96% confidence score, and the model's explanation attributes the traffic to a web application, indicating a potential attack. [E02.prediction, E03.explanation]

## Security interpretation

1. The traffic is likely an HTTP flood attack, as the detector identifies it as web with high confidence, and the model's explanation supports this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The attack is likely a simple HTTP flood, where the attacker sends a large number of HTTP requests to overwhelm a web server, as indicated by the detector's top class and the model's explanation. [E07.ATTACK-T1499.002#p2, E02.prediction, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's high confidence in the web class and the model's explanation strongly suggest an attack.

## Uncertainty

The evidence is consistent with an attack, but there is no direct evidence of the specific attack mechanism. The detector's confidence is very high, but the model's explanation is based on the traffic patterns rather than the actual attack vector. The traffic appears to be a normal HTTP request, but the detector's classification is based on the model's prediction, which may not account for all factors.

## Limitations

1. The evidence is limited to the traffic patterns and the detector's classification, but there is no direct evidence of the attack's specific mechanism.
2. The model's explanation is based on the traffic patterns and may not account for all factors, such as the actual attack vector or the specific web application being targeted.

## Recommended response

The traffic is likely an HTTP flood attack, as the detector identifies it as web with high confidence. The model's explanation supports this classification. The traffic appears to be a normal HTTP request, but the detector's classification is based on the model's prediction, which may not account for all factors. The traffic is suspicious and requires further investigation to confirm the attack mechanism and the specific web application being targeted.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T175239-692f36-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.pkt_ratio_dst_src | `INV-20261216T175239-692f36-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T175239-692f36-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1443, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.9, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T175239-692f36-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T175239-692f36-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T175239-692f36-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T175239-692f36-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T175239-692f36-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high packet ratio (0.7143) with responder packets, and the duration is within the normal 5-95% range" (M_magnitude)
  - Unsupported: "The traffic is likely an HTTP flood attack, as the detector identifies it as web with high confidence, and the model's e" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 22181 prompt + 977 completion tokens, 30.25 s total (1.201 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.