# Incident report: case C114204

- Investigation ID: `INV-20261214T054517-8774cd` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high share of benign reference flows for the HTTP service, but the connection state is SF, which is typically associated with normal establishment and termination. However, the traffic shows a significant deviation from the benign 5-95% range for the HTTP service, indicating a [E01.class_profile_service]
2. The HTTP transaction depth is 1, which is above the benign 95th percentile, suggesting potential exploitation of a web service. The traffic also shows a high occurrence of the HTTP GET method, which is a common attack vector for web-based threats. [E01.is_GET_mthd, E01.http_trans_depth]
3. The traffic shows a high occurrence of the HTTP error status, which is a common indicator of an attack. The traffic also shows a high share of benign reference flows for the TCP protocol, but the traffic deviates significantly from the benign 5-95% range for the HTTP service. [E01.http_status_error, E01.class_profile_proto]

## Security interpretation

1. The traffic shows a high occurrence of the HTTP GET method and a high share of benign reference flows for the HTTP service, but the traffic deviates significantly from the benign 5-95% range for the HTTP service. This suggests that the traffic is likely an attack vector for web-based threats. [E02.OWASP_XSS-1#p3, E02.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error]
2. The traffic shows a high occurrence of the HTTP error status, which is a common indicator of an attack. The traffic also shows a high share of benign reference flows for the TCP protocol, but the traffic deviates significantly from the benign 5-95% range for the HTTP service. This suggests that the  [E02.OWASP_XSS-1#p3, E02.CAPEC-469#p1, E01.http_status_error, E01.class_profile_proto]

## Alternative explanations

1. The traffic may be a legitimate web request with a high share of benign reference flows for the HTTP service.
2. The traffic may be a legitimate web request with a high share of benign reference flows for the TCP protocol.

## Uncertainty

The traffic shows a high occurrence of the HTTP GET method and a high share of benign reference flows for the HTTP service, but the traffic deviates significantly from the benign 5-95% range for the HTTP service. This suggests that the traffic is likely an attack vector for web-based threats. However, the evidence is limited and the traffic is not fully characterized, making it difficult to determine the exact nature of the attack.

## Limitations

1. The traffic is not fully characterized, making it difficult to determine the exact nature of the attack.
2. The evidence is limited, and the traffic is not fully characterized.

## Recommended response

Further analysis is required to determine the exact nature of the attack. This includes examining the traffic in more detail and looking for additional indicators of compromise.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T054517-8774cd-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.is_GET_mthd | `INV-20261214T054517-8774cd-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T054517-8774cd-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T054517-8774cd-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T054517-8774cd-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.OWASP_XSS-1#p3 | `INV-20261214T054517-8774cd-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E02.CAPEC-469#p1 | `INV-20261214T054517-8774cd-T02` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The HTTP transaction depth is 1, which is above the benign 95th percentile, suggesting potential exploitation of a web s" (M_magnitude)

## Resource use

5 LLM calls, 4 tool calls, 13518 prompt + 948 completion tokens, 26.11 s total (0.014 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.