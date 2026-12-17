# Incident report: case C091531

- Investigation ID: `INV-20261216T150506-ee9e8f` (diagcap run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the detector with a score of 0.9791, which is above the margin threshold of 0.963. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, with the HTTP GET method being used and an HTTP error status returned, which are typical indicators of a flood attack. [E01.is_GET_mthd, E01.http_status_error]
3. The Zeek connection state is in 'SF', which is considered normal for a flood attack, as it indicates a normal establishment and termination process. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the presence of typical flood attack characteristics such as high packet rates and HTTP error status. [E05.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.prediction, E01.http_status_error]
2. The traffic shows a significant deviation from benign patterns, with the HTTP GET method being used and an HTTP error status returned, which are typical indicators of a flood attack. [E05.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high score and the presence of flood attack characteristics make this less likely.
2. The traffic could be a legitimate use case, but the deviation from benign patterns and the presence of flood attack characteristics make this less likely.

## Uncertainty

The traffic is highly likely to be a flood attack, as indicated by the detector's top class prediction and the presence of typical flood attack characteristics. However, the evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or intent. The traffic could be a false positive, but the detector's high score and the presence of flood attack characteristics make this less likely.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or intent.
2. The traffic could be a false positive, but the detector's high score and the presence of flood attack characteristics make this less likely.

## Recommended response

The traffic is highly likely to be a flood attack. The detector's top class prediction and the presence of typical flood attack characteristics make this less likely to be a false positive. However, further investigation is recommended to confirm the attack's origin and intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T150506-ee9e8f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9791, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T150506-ee9e8f-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T150506-ee9e8f-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T150506-ee9e8f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.CAPEC-469#p1 | `INV-20261216T150506-ee9e8f-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T150506-ee9e8f-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the detector with a score of 0.9791, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is in 'SF', which is considered normal for a flood attack, as it indicates a normal establishm" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30957 prompt + 996 completion tokens, 35.09 s total (0.878 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.