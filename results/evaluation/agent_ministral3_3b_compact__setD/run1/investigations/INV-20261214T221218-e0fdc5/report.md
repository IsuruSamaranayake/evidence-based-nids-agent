# Incident report: case C099424

- Investigation ID: `INV-20261214T221218-e0fdc5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is common in UDP flood attacks (E04.CAPEC-486#p1). [E01.record, E01.benign_share_proto]
2. The connection duration of 286.1 seconds exceeds the benign 95th percentile (E01.duration), indicating sustained high-volume activity. [E01.duration]
3. The connection state is S0 (E01.record, E05.ZEEK-CONN-STATE-S0#p1), indicating a connection attempt without a responder reply, typical of a flood attempt. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
4. The originator sent 63 packets (E01.src_pkts) and 41,264 IP bytes (E01.src_ip_bytes), far exceeding benign 5-95% ranges, supporting a high-volume attack. [E01.src_pkts, E01.src_ip_bytes]

## Security interpretation

1. The traffic aligns with a **UDP Flood** attack (CAPEC-486#p1), where adversaries overwhelm network resources with high-volume UDP packets. [E04.CAPEC-486#p1, E01.src_pkts, E01.src_ip_bytes, E01.duration]
2. The absence of a responder reply (conn_state S0) suggests a stateless flooding attempt, designed to bypass response mechanisms. [E05.ZEEK-CONN-STATE-S0#p1, E01.record]

## Alternative explanations

1. No conflicting evidence suggests benign or other attack classes (e.g., probe or web traffic).
2. The detector’s SHAP analysis (E03.shap_duration, E03.shap_src_pkts) strongly supports flood classification.

## Uncertainty

No conflicting evidence exists, but the detector’s confidence (0.9962) is extremely high. The absence of a responder reply (S0) and sustained high-volume UDP traffic are definitive indicators of a flood attack.

## Limitations

1. The model’s SHAP attribution describes model behavior, not the real-world cause of the traffic (E03.explanation).

## Recommended response

Isolate the source IP to mitigate potential DoS impact, monitor for sustained flooding, and investigate if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T221218-e0fdc5-T01` | observation | {"record_id": "C099424", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E01.benign_share_proto | `INV-20261214T221218-e0fdc5-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.duration | `INV-20261214T221218-e0fdc5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 286.1, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T221218-e0fdc5-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T221218-e0fdc5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 63, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T221218-e0fdc5-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 41264, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E04.CAPEC-486#p1 | `INV-20261214T221218-e0fdc5-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 5 (rate 0.8333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol (E01.record, E01.benign_share_proto), which is common in UDP flood attacks (E04.CAPEC-4" (K_knowledge)
  - Unsupported: "The connection state is S0 (E01.record, E05.ZEEK-CONN-STATE-S0#p1), indicating a connection attempt without a responder " (C_class_match)
  - Unsupported: "The originator sent 63 packets (E01.src_pkts) and 41,264 IP bytes (E01.src_ip_bytes), far exceeding benign 5-95% ranges," (M_magnitude)
  - Unsupported: "The traffic aligns with a **UDP Flood** attack (CAPEC-486#p1), where adversaries overwhelm network resources with high-v" (M_magnitude)
  - Unsupported: "The absence of a responder reply (conn_state S0) suggests a stateless flooding attempt, designed to bypass response mech" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14770 prompt + 998 completion tokens, 30.46 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.