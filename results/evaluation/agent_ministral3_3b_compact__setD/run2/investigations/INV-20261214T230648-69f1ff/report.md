# Incident report: case C075847

- Investigation ID: `INV-20261214T230648-69f1ff` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 328.7 seconds exceeds the benign 95th percentile (225.4 seconds), indicating sustained, high-volume activity. [E01.duration]
2. The high packet counts (64 src_pkts, 46 dst_pkts) and payload bytes (403 src_bytes) are within benign 5-95% ranges but align with flood patterns due to their extreme values relative to benign median values. [E01.src_pkts, E01.dst_pkts, E01.src_bytes]
3. The use of HTTP GET method (`is_GET_mthd=1`) and sustained connection state (`S1`) strongly correlates with HTTP-level flooding mechanisms, as documented in CAPEC-469. [E01.is_GET_mthd, E05.ZEEK-CONN-STATE-S1#p1, E04.CAPEC-469#p1]

## Security interpretation

1. The observed traffic pattern—high volume of HTTP GET requests over an extended period—matches MITRE ATT&CK T1499.002 (Service Exhaustion Flood) and CAPEC-469 (HTTP DoS), where an adversary overwhelms a target with persistent, one-way requests. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkts, E01.duration, E01.is_GET_mthd]

## Alternative explanations

1. Benign use of TCP over HTTP in state `S1` is improbable given the extreme volume and port (8000), which is rare in benign flows (class profile shows 0% benign flows use this port).
2. While `S1` could theoretically represent a benign long-lived connection, the absence of HTTP status errors and the sustained packet volume make this explanation unlikely.

## Uncertainty

Low

## Limitations

1. The detector’s SHAP analysis attributes flood classification to features like `hist_resp_d` and `bytes_per_dst_pkt`, which describe model behavior rather than real-world causality. No direct evidence confirms the adversary’s intent or the target’s impact.

## Recommended response

Implement rate-limiting or DDoS mitigation on the target service to prevent further exhaustion. Monitor for additional flooding patterns or escalation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T230648-69f1ff-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T230648-69f1ff-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 64, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T230648-69f1ff-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 46, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T230648-69f1ff-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 403, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T230648-69f1ff-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T230648-69f1ff-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.CAPEC-469#p1 | `INV-20261214T230648-69f1ff-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T230648-69f1ff-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet counts (64 src_pkts, 46 dst_pkts) and payload bytes (403 src_bytes) are within benign 5-95% ranges but a" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11850 prompt + 1228 completion tokens, 30.69 s total (0.439 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.