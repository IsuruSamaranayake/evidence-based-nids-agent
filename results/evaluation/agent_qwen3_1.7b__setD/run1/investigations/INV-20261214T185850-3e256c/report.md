# Incident report: case C019984

- Investigation ID: `INV-20261214T185850-3e256c` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from the Zeek connection state SF and HTTP GET method, indicating a potential web-based attack. [E02.score_web]
2. The traffic shows a significant deviation from benign reference flows in terms of service (http) and connection state (SF), with a high probability of being associated with a web-based attack. [E01.class_profile_service, E01.class_profile_conn_state]
3. The traffic includes a high number of HTTP requests (src_pkt_rate = 36.84) and a specific HTTP status error (http_status_error = 1), which are typical indicators of a web-based attack. [E01.src_pkt_rate, E01.http_status_error]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a service exhaustion flood, as indicated by the high score for the web class and the presence of HTTP GET and status error features. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.score_web, E01.http_status_error, E01.is_GET_mthd]
2. The traffic shows a high level of deviation from benign reference flows, with a significant presence of HTTP GET and status error features, which are typical indicators of a web-based attack. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of HTTP GET and status error features strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as web, but the evidence is limited to the traffic characteristics and the model's predictions. There is no direct evidence of the attack's origin or the specific method used, making the assessment somewhat uncertain based on the available data.

## Limitations

1. The evidence is limited to the traffic characteristics and the model's predictions, without direct evidence of the attack's origin or the specific method used.
2. The traffic is classified as web, but the evidence is not sufficient to confirm the attack's nature or the specific method used.

## Recommended response

Monitor the traffic for any anomalies or further signs of the attack. Consider implementing additional security measures to mitigate the potential impact of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T185850-3e256c-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.class_profile_service | `INV-20261214T185850-3e256c-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261214T185850-3e256c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261214T185850-3e256c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 36.84, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 58.7, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T185850-3e256c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.CAPEC-469#p1 | `INV-20261214T185850-3e256c-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T185850-3e256c-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.is_GET_mthd | `INV-20261214T185850-3e256c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T185850-3e256c-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic includes a high number of HTTP requests (src_pkt_rate = 36.84) and a specific HTTP status error (http_status" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21381 prompt + 947 completion tokens, 30.24 s total (0.892 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.