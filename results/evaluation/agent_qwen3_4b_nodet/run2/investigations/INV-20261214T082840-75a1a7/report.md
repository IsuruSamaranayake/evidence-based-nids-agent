# Incident report: case C161876

- Investigation ID: `INV-20261214T082840-75a1a7` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow shows UDP with connection state S0 (no reply) and high source packet rate (3949 pps) as per E01.src_pkt_rate and E03.ZEEK-CONN-STATE-S0#p1 [E01.src_pkt_rate, E03.ZEEK-CONN-STATE-S0#p1]
2. Service '-' occurs in 84.48% of flood flows and connection state S0 occurs in 40.19% of flood flows as per E01.class_profile_service and E01.class_profile_conn_state [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. This matches MITRE CAPEC-486 (UDP Flood) which uses high-volume UDP traffic to overwhelm bandwidth, as supported by E02.CAPEC-486#p1 and E01.src_pkt_rate [E02.CAPEC-486#p1, E01.src_pkt_rate]

## Alternative explanations

1. Probe (98.62% for service '-') but lacks interactive traffic patterns

## Uncertainty

Port 5351 is non-standard but flood attacks can use any port; no conflicting evidence for benign use

## Limitations

1. No HTTP fields indicate web activity

## Recommended response

Block UDP traffic to port 5351 and monitor for sustained high packet rates

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T082840-75a1a7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E03.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T082840-75a1a7-T03` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.class_profile_service | `INV-20261214T082840-75a1a7-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T082840-75a1a7-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E02.CAPEC-486#p1 | `INV-20261214T082840-75a1a7-T02` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 3 tool calls, 22870 prompt + 4287 completion tokens, 71.43 s total (0.01 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.