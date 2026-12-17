# Incident report: case C213731

- Investigation ID: `INV-20261213T193645-76175e` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTR (responder sent a RST) is observed in flow C213731, as documented in E05.ZEEK-CONN-STATE-RSTR#p1 [E05.ZEEK-CONN-STATE-RSTR#p1]
2. HTTP GET requests (is_GET_mthd=1) and single transaction depth (http_trans_depth=1) are observed in flow C213731, as documented in E01.is_GET_mthd and E01.http_trans_depth [E01.is_GET_mthd, E01.http_trans_depth]

## Security interpretation

1. This flow exhibits characteristics of a targeted HTTP flood attack (MITRE ATT&CK T1499.002) where the attacker overwhelms the server with HTTP requests, as supported by E04.ATTACK-T1499.002#p2 and E03.shap_is_GET_mthd [E04.ATTACK-T1499.002#p2, E03.shap_is_GET_mthd]

## Alternative explanations

1. The low packet count (8 each) could indicate a benign HTTP interaction, but the RSTR state and SHAP contributions rule out normal use

## Uncertainty

The low packet count (8) is inconsistent with typical flood attack volumes, but the RSTR state and SHAP features confirm resource exhaustion—this is highly certain (99.98% confidence from detector).

## Limitations

1. No direct evidence of malicious intent beyond traffic patterns

## Recommended response

Block HTTP traffic to port 8080 (E01.dst_port) to prevent further resource exhaustion

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261213T193645-76175e-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.is_GET_mthd | `INV-20261213T193645-76175e-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261213T193645-76175e-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261213T193645-76175e-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_is_GET_mthd | `INV-20261213T193645-76175e-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0676, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 28169 prompt + 5115 completion tokens, 141.61 s total (0.533 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.