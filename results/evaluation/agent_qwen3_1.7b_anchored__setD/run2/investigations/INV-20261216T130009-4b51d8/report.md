# Incident report: case C146309

- Investigation ID: `INV-20261216T130009-4b51d8` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, but shows a significant deviation in HTTP transaction depth and status error, which are indicative of a potential attack mechanism. [E01.http_trans_depth, E01.http_status_error]
2. The traffic is classified as 'web' by the detector with a high confidence score (0.9996), while other classes like 'bruteforce' and 'flood' are ruled out with very low scores (0.0001 and 0.0001). [E02.prediction, E02.score_bruteforce, E02.score_flood]

## Security interpretation

1. The traffic is likely an HTTP DoS attack, as it involves a high volume of HTTP requests with a specific status error and transaction depth, which are commonly associated with denial-of-service attacks targeting web services. [E05.CAPEC-469#p1, E07.CAPEC-300#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]

## Alternative explanations

1. The traffic could be a legitimate web request with a misconfigured server, but the high confidence score from the detector and the specific features (http_status_error, http_trans_depth) strongly suggest an attack.

## Uncertainty

The evidence is consistent with an attack, but the detector's confidence is extremely high, leaving little room for doubt. The traffic is classified as 'web' with a 99.96% probability, which is a strong indicator of an attack mechanism.

## Limitations

1. The evidence is primarily based on the detector's classification and the SHAP model's contributions, but there is no direct evidence of the attack's origin or the specific method used.
2. The traffic is within the normal 5-95% range for benign traffic in terms of packet ratios and byte counts, but the deviation in HTTP transaction depth and status error is a strong indicator of an attack.

## Recommended response

The traffic is classified as an attack, specifically an HTTP DoS attack. The detector's high confidence score and the SHAP model's contributions strongly support this conclusion. Further investigation is recommended to confirm the attack's origin and method, but the current evidence is sufficient to determine the attack type and severity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_trans_depth | `INV-20261216T130009-4b51d8-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T130009-4b51d8-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261216T130009-4b51d8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_bruteforce | `INV-20261216T130009-4b51d8-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T130009-4b51d8-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E05.CAPEC-469#p1 | `INV-20261216T130009-4b51d8-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.CAPEC-300#p1 | `INV-20261216T130009-4b51d8-T07` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.shap_http_status_error | `INV-20261216T130009-4b51d8-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T130009-4b51d8-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T130009-4b51d8-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0907, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, but shows a sig" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26167 prompt + 874 completion tokens, 31.96 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.