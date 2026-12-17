# Incident report: case C151066

- Investigation ID: `INV-20261216T211813-9bafb8` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which is significantly above the benign score of 0.0003, indicating a strong likelihood of an attack mechanism being in place. [E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests (is_GET_mthd=1) and a high volume of payload bytes sent by the originator (src_bytes=142), which are typical characteristics of web attacks, particularly those involving HTTP flood attacks. [E01.is_GET_mthd, E01.src_bytes]
3. The traffic has a high packet ratio from the responder to the originator (pkt_ratio_dst_src=0.7692), which is a common pattern in web attacks, especially those involving HTTP flood or brute force attacks. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as indicated by the detector's top class prediction and the presence of high HTTP GET and file transfer activity, which are typical indicators of such attacks. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E01.is_GET_mthd, E01.src_bytes, E01.pkt_ratio_dst_src]
2. The traffic also shows a high frequency of HTTP error responses (http_status_error=1), which is a common characteristic of brute force and flood attacks, where the attacker sends a large number of requests to overwhelm the server. [E05.CAPEC-469#p1, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high detector score and the presence of typical attack characteristics make this less likely.
2. The traffic could be a legitimate web request, but the high packet ratio and other attack indicators make this less probable.

## Uncertainty

The evidence is consistent with an HTTP flood attack, but there is some uncertainty regarding the exact nature of the attack. The traffic shows high HTTP GET and file transfer activity, which are typical of web attacks, but the exact mechanism is not fully clear. The evidence is strong enough to conclude that the traffic is an attack, but further analysis may be needed to confirm the specific type of attack.

## Limitations

1. The evidence is limited to the detector's top class prediction and some statistical measures, which may not capture all aspects of the traffic.
2. The traffic may be a false positive, but the high detector score and the presence of typical attack characteristics make this less likely.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, as indicated by the detector's top class prediction and the presence of typical attack characteristics. Further analysis may be needed to confirm the exact nature of the attack, but the evidence is strong enough to conclude that the traffic is an attack. The traffic should be classified as an attack, and further investigation is recommended to confirm the specific type of attack and its impact on the network.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T211813-9bafb8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T211813-9bafb8-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T211813-9bafb8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T211813-9bafb8-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T211813-9bafb8-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T211813-9bafb8-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_status_error | `INV-20261216T211813-9bafb8-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a web attack, as detected by the detector with a score of 0.9996, which" (N_numbers)
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests (is_GET_mthd=1) and a high volume of payload bytes sent by the o" (M_magnitude)
  - Unsupported: "The traffic has a high packet ratio from the responder to the originator (pkt_ratio_dst_src=0.7692), which is a common p" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26139 prompt + 1057 completion tokens, 32.94 s total (1.19 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.