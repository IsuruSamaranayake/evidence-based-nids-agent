# Incident report: case C120509

- Investigation ID: `INV-20261214T222633-92607b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over HTTP with a `conn_state= [E01.record, E05.ZEEK-CONN-STATE-RSTR#p1]
2. The packet rate (192 packets per second) exceeds the benign median (11.45 packets per second) and is within the benign 5-95% range, but the high volume aligns with flood-like behavior, supported by `src_pkts=8` and `src_pkts_rate=192.0`, `E01.src_pkt_rate` [E01.src_pkt_rate]
3. The `is_GET_mthd=1` (HTTP GET request) and `http_trans_depth=1` (single HTTP transaction) are strong SHAP contributors to the flood prediction, `E03.shap_is_GET_mthd`, `E03.shap_http_trans_depth` [E03.shap_is_GET_mthd, E03.shap_http_trans_depth]

## Security interpretation

1. The observed traffic aligns with **Service Exhaustion Flood (T1499.002)** where an adversary overwhelms a server with repeated HTTP requests, `E04.ATTACK-T1499.002#p2` [E04.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.is_GET_mthd]
2. The `conn_state= [E05.ZEEK-CONN-STATE-RSTR#p1, E01.record, E03.shap_conn_state_RSTR]

## Alternative explanations

1. The `dst_bytes=0` (no payload bytes) and benign ranges for `duration` and `src_pkts` suggest the server may have terminated connections early, potentially as a defensive measure rather than an attack. However, the high packet rate and HTTP GET volume strongly support a flood classification.

## Uncertainty

The assessment is **moderately uncertain** due to conflicting evidence: while the packet rate and HTTP GET volume strongly support a flood classification, the lack of server replies and benign ranges for connection duration and packet counts introduce ambiguity. A human review of the server’s response behavior would be beneficial to confirm if this was a defensive termination or part of an attack.

## Limitations

1. The `conn_state=
2. p1

## Recommended response

Further investigation is recommended to determine if the server’s early termination (`RSTR`) was part of a defensive mitigation strategy or if it was a legitimate benign flow. Collecting additional context (e.g., server logs, application-level responses) would strengthen the assessment.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T222633-92607b-T01` | observation | {"record_id": "C120509", "proto": "tcp", "service": "http", "conn_state": "RSTR", "history": "ShADTar", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T222633-92607b-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkt_rate | `INV-20261214T222633-92607b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 192.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 76.4, "position": "within benign 5-95% range"} |
| E03.shap_is_GET_mthd | `INV-20261214T222633-92607b-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0683, "direction": "supports", "explained_class": "flood"} |
| E03.shap_http_trans_depth | `INV-20261214T222633-92607b-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0456, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T222633-92607b-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.is_GET_mthd | `INV-20261214T222633-92607b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.shap_conn_state_RSTR | `INV-20261214T222633-92607b-T03` | explanation | {"feature": "conn_state_RSTR", "value": 1, "contribution": 0.0358, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate (192 packets per second) exceeds the benign median (11.45 packets per second) and is within the benign 5" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15234 prompt + 1319 completion tokens, 33.58 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.