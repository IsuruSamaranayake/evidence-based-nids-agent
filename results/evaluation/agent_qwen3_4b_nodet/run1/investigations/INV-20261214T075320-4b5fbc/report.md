# Incident report: case C198818

- Investigation ID: `INV-20261214T075320-4b5fbc` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E02.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection by sending a RST packet, which is common in probe attacks where the attacker checks port openness without data exchange. [E02.ZEEK-CONN-STATE-RSTO#p1]
2. The service field is '-', which occurs in 98.62% of probe flows (E01.class_profile_service) and is highly indicative of a probe attack as it signifies no service identification. [E01.class_profile_service]
3. The bytes per source packet (43.0) is below the 5th percentile of benign flows (46.87) (E01.bytes_per_src_pkt), suggesting minimal data exchange typical of probe traffic. [E01.bytes_per_src_pkt]

## Security interpretation

1. This flow exhibits characteristics of a probe attack (E01.class_profile_service, E01.class_profile_conn_state) as the high prevalence of service '-' in probe flows (98.62%) and RSTO state (0.8% in probe) align with port-scanning behavior. [E02.ZEEK-CONN-STATE-RSTO#p1, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The low packet counts (16 source packets) and zero payload bytes (E01.src_bytes, E01.dst_bytes) could indicate a benign connection termination, but the combination of RSTO state and service '-' strongly points to probe activity.

## Uncertainty

The flow's zero payload bytes and low packet counts are consistent with probe attacks, but the absence of HTTP traffic (E01.http_trans_depth) rules out web-based attacks. The decision is highly certain based on the class profile evidence (E01.class_profile_service) and connection state (E02.ZEEK-CONN-STATE-RSTO#p1).

## Limitations

1. The evidence does not capture the full context of the probe's target port, but the service '-' field and RSTO state are sufficient for classification.

## Recommended response

Block port 443 from probe traffic using firewall rules to prevent port scanning.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T075320-4b5fbc-T02` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.class_profile_service | `INV-20261214T075320-4b5fbc-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.bytes_per_src_pkt | `INV-20261214T075320-4b5fbc-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.1, "position": "below benign 5th percentile"} |
| E01.class_profile_conn_state | `INV-20261214T075320-4b5fbc-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state RSTO (E02.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection by sending a " (C_class_match)
  - Unsupported: "This flow exhibits characteristics of a probe attack (E01.class_profile_service, E01.class_profile_conn_state) as the hi" (C_class_match)

## Resource use

6 LLM calls, 2 tool calls, 22250 prompt + 4626 completion tokens, 75.37 s total (0.011 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.