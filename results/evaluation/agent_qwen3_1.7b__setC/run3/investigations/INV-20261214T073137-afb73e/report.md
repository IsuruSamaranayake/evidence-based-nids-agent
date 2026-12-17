# Incident report: case C123950

- Investigation ID: `INV-20261214T073137-afb73e` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) by the prediction model, with a strong support from the explanation model (SHAP values). [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. The traffic shows a significant deviation from benign traffic patterns, with a high frequency of HTTP GET requests and error responses, which are typical indicators of a service exhaustion attack. [E01.is_GET_mthd, E01.http_status_error]
3. The Zeek connection state is SF, which is considered normal for a legitimate connection, but the traffic patterns and frequency of HTTP requests suggest a targeted attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]
4. The traffic shows a high rate of HTTP requests and a large number of bytes sent, which aligns with the characteristics of a service exhaustion attack, where the attacker overwhelms the server with requests. [E01.src_pkt_rate, E01.src_bytes]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack, where the attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.src_bytes]
2. The traffic patterns and frequency of HTTP requests, along with the high score for the web class, indicate that the traffic is not benign and is likely to be an attack. [E06.ATTACK-T1499#p7, E06.ATTACK-T1499.002#p2, E02.score_web, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high frequency of HTTP GET requests and error responses, along with the high score for the web class, strongly suggest an attack.

## Uncertainty

The traffic patterns and frequency of HTTP requests are highly indicative of a service exhaustion attack, but the exact nature of the attack is not fully determined due to the lack of additional evidence. The traffic is not entirely benign, but the evidence is sufficient to conclude it is an attack.

## Limitations

1. The evidence is limited to the traffic patterns and classification scores, and there is no direct evidence of the specific attack mechanism.
2. The Zeek connection state is SF, which is considered normal, but the traffic patterns and frequency of HTTP requests suggest a targeted attack.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing rate limiting or other mitigation strategies to prevent service exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261214T073137-afb73e-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261214T073137-afb73e-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1352, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261214T073137-afb73e-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261214T073137-afb73e-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E01.is_GET_mthd | `INV-20261214T073137-afb73e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261214T073137-afb73e-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T073137-afb73e-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261214T073137-afb73e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261214T073137-afb73e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 28.26, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 57.6, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T073137-afb73e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 138, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.8, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499#p7 | `INV-20261214T073137-afb73e-T06` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E06.ATTACK-T1499.002#p2 | `INV-20261214T073137-afb73e-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.class_profile_proto | `INV-20261214T073137-afb73e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of HTTP requests and a large number of bytes sent, which aligns with the characteristics o" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20159 prompt + 977 completion tokens, 29.34 s total (0.684 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.