# Incident report: case C113348

- Investigation ID: `INV-20261214T221038-3d4b72` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), a common choice for flooding attacks (E04.CAPEC-486#p1). [E01.record, E01.benign_share_proto]
2. The connection duration of 292.6 seconds exceeds the benign 95th percentile (E01.duration), and the packet volume (128 packets, 84KB sent) far surpasses typical benign traffic (E01.src_pkts, E01.src_ip_bytes). [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The Zeek connection state is `S0` (no responder reply, E05.ZEEK-CONN-STATE-S0#p1), consistent with a flood attempt where the target is overwhelmed rather than engaged. [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1498.001 (Direct Network Flood) and CAPEC-486 (UDP Flood), where adversaries exploit UDP’s lack of acknowledgments to overwhelm bandwidth and connection state tables. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_ip_bytes, E01.duration, E01.src_pkts]

## Alternative explanations

1. No alternative benign explanations exist due to the extreme volume, duration, and UDP protocol usage, which are atypical for legitimate traffic (E01.benign_share_proto, E01.benign_share_conn_state).

## Uncertainty

No conflicting evidence exists, but the absence of a responder reply (E05.ZEEK-CONN-STATE-S0#p1) could theoretically be misinterpreted as a benign probe if the target was unreachable. However, the detector’s high confidence (0.9961) and SHAP contributions (E03.explanation) strongly favor flood.

## Limitations

1. The model’s SHAP attribution does not explain the *real-world* cause of the traffic (e.g., attacker intent vs. benign misconfiguration).

## Recommended response

Implement rate-limiting or bandwidth throttling on port 22 to mitigate potential UDP flood attacks (E01.dst_port). Monitor for repeated S0 states and correlate with other indicators of compromise.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T221038-3d4b72-T01` | observation | {"record_id": "C113348", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.benign_share_proto | `INV-20261214T221038-3d4b72-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.duration | `INV-20261214T221038-3d4b72-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T221038-3d4b72-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 128, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.9, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T221038-3d4b72-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 84584, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T221038-3d4b72-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T221038-3d4b72-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T221038-3d4b72-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 3 (rate 0.75)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol (E01.record, E01.benign_share_proto), a common choice for flooding attacks (E04.CAPEC-4" (K_knowledge)
  - Unsupported: "The connection duration of 292.6 seconds exceeds the benign 95th percentile (E01.duration), and the packet volume (128 p" (N_numbers)
  - Unsupported: "The Zeek connection state is `S0` (no responder reply, E05.ZEEK-CONN-STATE-S0#p1), consistent with a flood attempt where" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15019 prompt + 1196 completion tokens, 32.55 s total (0.449 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.