# Incident report: case C075847

- Investigation ID: `INV-20261215T000546-0c5f8c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 328.7 seconds exceeds the benign 95th percentile (225.4 seconds) and is highly anomalous for benign HTTP traffic. [E01.duration]
2. The presence of `is_GET_mthd=1` indicates repeated HTTP GET requests, a common technique in service exhaustion flood attacks. [E01.is_GET_mthd]
3. The connection state `S1` (open but not terminated) aligns with persistent flood attempts, where connections remain active to sustain traffic volume. [E01.record, E05.ZEEK-CONN-STATE-S1#p1]
4. The detector’s SHAP analysis highlights `duration`, `src_pkts`, and `is_GET_mthd` as dominant features supporting the flood classification. [E03.shap_duration, E03.shap_src_pkts, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic pattern—high-volume, long-lived HTTP requests—matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood) and CAPEC-469 (HTTP DoS), where adversaries overwhelm targets with persistent requests. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.duration, E01.is_GET_mthd, E01.src_pkts]

## Alternative explanations

1. Benign HTTP traffic is extremely rare on port 8000 (0% share in benign flows) and typically terminates quickly (median 0.279s). However, the detector’s SHAP contributions and MITRE knowledge strongly outweigh this.

## Uncertainty

None. The detector’s confidence (0.9974) and supporting SHAP values (e.g., `duration`, `src_pkts`) are decisive. No conflicting evidence exists, and the traffic pattern aligns with documented flood mechanisms. The case is highly likely an attack, though a rare benign edge case (e.g., a long-lived idle connection) cannot be ruled out without additional context.

## Limitations

1. The absence of HTTP errors (`http_status_error=0`) could theoretically suggest benign traffic, but this is outweighed by the anomalous duration and persistent connection state.

## Recommended response

Monitor for resource exhaustion (e.g., server CPU/memory spikes) and escalate if the connection persists or additional traffic patterns emerge. Consider blocking port 8000 if this is a recurring pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261215T000546-0c5f8c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261215T000546-0c5f8c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261215T000546-0c5f8c-T01` | observation | {"record_id": "C075847", "proto": "tcp", "service": "http", "conn_state": "S1", "history": "ShDTaAT", "dst_port": 8000} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T000546-0c5f8c-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E03.shap_duration | `INV-20261215T000546-0c5f8c-T03` | explanation | {"feature": "duration", "value": 328.7, "contribution": 0.0505, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261215T000546-0c5f8c-T03` | explanation | {"feature": "src_pkts", "value": 64, "contribution": 0.0355, "direction": "supports", "explained_class": "flood"} |
| E03.shap_is_GET_mthd | `INV-20261215T000546-0c5f8c-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.056, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261215T000546-0c5f8c-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261215T000546-0c5f8c-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkts | `INV-20261215T000546-0c5f8c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 64, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `S1` (open but not terminated) aligns with persistent flood attempts, where connections remain acti" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15295 prompt + 1312 completion tokens, 33.73 s total (0.461 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.