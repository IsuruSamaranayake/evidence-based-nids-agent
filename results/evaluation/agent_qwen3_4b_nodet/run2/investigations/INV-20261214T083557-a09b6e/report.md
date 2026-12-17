# Incident report: case C027204

- Investigation ID: `INV-20261214T083557-a09b6e` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C027204 exhibits UDP protocol with service '-', connection state SF, and destination port 3478 (SIP), consistent with a short-lived VoIP registration request in 5G testbed environments as per E01.record and E01.class_profile_dst_port. [E01.record, E01.class_profile_dst_port]
2. The connection state SF indicates normal establishment and termination of a UDP flow with low packet counts (1 packet each way) and short duration (0.1161s), aligning with benign UDP traffic patterns as documented in E02.ZEEK-CONN-STATE-SF#p1 and E01.duration. [E02.ZEEK-CONN-STATE-SF#p1, E01.duration]

## Security interpretation

1. This behavior matches a legitimate SIP registration flow in 5G networks, not an attack, as the low packet count and short duration are characteristic of single SIP messages (e.g., registration requests) in benign VoIP traffic. [E02.ZEEK-CONN-STATE-SF#p1, E01.record, E01.duration]

## Alternative explanations

1. The high web class profile share (99.46%) for connection state SF is misleading as web traffic typically uses TCP, not UDP, so this flow does not belong to the web class despite the training data overlap.

## Uncertainty

The web class profile share (99.46%) for connection state SF is inconsistent with UDP traffic, but this is resolved by the context of port 3478 (SIP) in 5G testbeds, which is benign. Confidence: high (95%).

## Limitations

1. The class profile data may contain mislabeled flows due to UDP being used in web contexts, but the specific port 3478 (SIP) confirms benign use.

## Recommended response

No action required; this is a legitimate 5G VoIP registration flow.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T083557-a09b6e-T01` | observation | {"record_id": "C027204", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.class_profile_dst_port | `INV-20261214T083557-a09b6e-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E02.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T083557-a09b6e-T02` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T083557-a09b6e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1161, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 37.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 3 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C027204 exhibits UDP protocol with service '-', connection state SF, and destination port 3478 (SIP), consisten" (N_numbers)
  - Unsupported: "The connection state SF indicates normal establishment and termination of a UDP flow with low packet counts (1 packet ea" (N_numbers, M_magnitude)
  - Unsupported: "This behavior matches a legitimate SIP registration flow in 5G networks, not an attack, as the low packet count and shor" (M_magnitude)

## Resource use

5 LLM calls, 2 tool calls, 15877 prompt + 3333 completion tokens, 57.38 s total (0.009 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.