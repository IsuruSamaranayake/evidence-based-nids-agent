# Incident report: case C090209

- Investigation ID: `INV-20261214T094040-7338b2` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' occurs in 71.75% of benign reference flows (E01.benign_share_conn_state) and aligns with normal TCP connection establishment and termination. [E01.benign_share_conn_state]
2. Despite a packet rate of 24,300 packets per second being above the benign 95th percentile (11.45 packets/sec, E01.src_pkt_rate), the connection duration (0.000358 seconds, E01.duration) and low payload bytes (289 src_bytes, 126 dst_bytes, E01.src_bytes, E01.dst_bytes) suggest a transient, non-sustan [E01.duration, E01.src_bytes, E01.dst_bytes]
3. The SHAP explanation supports benign classification, with contributions from benign features such as `http_status_error=0` (E03.shap_http_status_error) and `conn_state_SF` (E03.shap_conn_state_SF) outweighing opposing features like `http_trans_depth=1` (E03.shap_http_trans_depth) and `service='-'` ( [E03.shap_http_status_error, E03.shap_conn_state_SF, E03.shap_http_trans_depth, E03.shap_service_-]

## Security interpretation

1. The transient, high-rate TCP connection could be indicative of a brief, non-malicious interaction (e.g., a rapid test or a low-volume service query), rather than an attack mechanism like a flood or brute-force attempt. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.duration, E01.src_bytes]
2. The absence of HTTP methods (e.g., GET requests, E01.is_GET_mthd) and the low byte counts suggest this is not a typical web interaction, but the connection state and benign profile do not support an attack classification. [E06.OWASP_XSS-1#p2, E06.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.files_total_bytes]

## Alternative explanations

1. The high packet rate could be due to a legitimate but unusual service interaction (e.g., a high-frequency API call or a specialized protocol exchange).
2. The transient nature of the connection and low payload bytes make it difficult to definitively classify as benign or malicious without additional context.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection state and benign SHAP contributions support benign classification, the extreme packet rate raises suspicion for a transient attack. Additional context or longer-term monitoring would be required to resolve this ambiguity.

## Limitations

1. The model’s prediction (benign score 0.3972, E02.score_benign) is not strongly confident, and the high packet rate alone is not sufficient to classify this as an attack without further investigation.
2. The lack of service identification (service='-', E01.benign_share_service) and the brief interaction duration (E01.duration) limit the ability to rule out non-standard benign behaviors.

## Recommended response

Monitor the connection for extended periods to observe sustained behavior. If no anomalous patterns emerge, classify as benign; otherwise, investigate further for transient but high-rate interactions.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T094040-7338b2-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T094040-7338b2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.src_bytes | `INV-20261214T094040-7338b2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 289, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 64.1, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T094040-7338b2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 126, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 39.4, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261214T094040-7338b2-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0443, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261214T094040-7338b2-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0182, "direction": "supports", "explained_class": "benign"} |
| E03.shap_http_trans_depth | `INV-20261214T094040-7338b2-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": -0.0214, "direction": "opposes", "explained_class": "benign"} |
| E03.shap_service_- | `INV-20261214T094040-7338b2-T03` | explanation | {"feature": "service_-", "value": 1, "contribution": -0.0133, "direction": "opposes", "explained_class": "benign"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T094040-7338b2-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T094040-7338b2-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261214T094040-7338b2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E06.OWASP_XSS-1#p2 | `INV-20261214T094040-7338b2-T06` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E06.OWASP_XSS-1#p3 | `INV-20261214T094040-7338b2-T06` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.is_GET_mthd | `INV-20261214T094040-7338b2-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T094040-7338b2-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Despite a packet rate of 24,300 packets per second being above the benign 95th percentile (11.45 packets/sec, E01.src_pk" (N_numbers, M_magnitude)
  - Unsupported: "The absence of HTTP methods (e.g., GET requests, E01.is_GET_mthd) and the low byte counts suggest this is not a typical " (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20481 prompt + 1875 completion tokens, 41.78 s total (0.654 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.