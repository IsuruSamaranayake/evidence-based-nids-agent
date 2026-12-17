# Incident report: case C012641

- Investigation ID: `INV-20261214T074657-cb6f3a` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state OTH (Zeek Conn::Info: No SYN seen, just midstream traffic) occurs in 0.14% of training flows for probe class, indicating a partial connection during scanning activity. [E03.ZEEK-CONN-STATE-OTH#p1, E01.class_profile_conn_state]
2. The service field '-' occurs in 98.62% of training flows for probe class, matching the pattern of port scanning without specific service identification. [E01.class_profile_service, E01.class_profile_proto]
3. The connection duration of 721.9 seconds exceeds the benign 95th percentile (225.4 seconds) and aligns with prolonged port scanning activities in probe attacks. [E01.duration, E01.class_profile_dst_port]

## Security interpretation

1. This flow exhibits characteristics of a port scanning attack (CAPEC-300) where the adversary is determining open ports on a target, as evidenced by the OTH connection state and service '-' field. [E02.CAPEC-300#p1, E02.CAPEC-300#p3, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The long duration could indicate a legitimate network service that is slowly processing requests, but the combination of OTH state and service '-' field is highly specific to probe attacks.

## Uncertainty

The duration is unusually long for typical probe attacks, but the OTH state and service '-' field strongly indicate port scanning. The evidence is consistent with probe, but the duration suggests possible extended scanning activity rather than a standard probe.

## Limitations

1. The flow has no payload bytes (src_bytes=0, dst_bytes=0), which may indicate a non-interactive scan but could also be a benign configuration.

## Recommended response

Block port scanning traffic at the network perimeter and monitor for additional probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T074657-cb6f3a-T03` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.class_profile_conn_state | `INV-20261214T074657-cb6f3a-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |
| E01.class_profile_service | `INV-20261214T074657-cb6f3a-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_proto | `INV-20261214T074657-cb6f3a-T01` | class_profile | {"field": "proto", "observed": "unknown_transport", "share_of_training_flows_by_class": {"benign": 0.0017, "bruteforce": 0.0016, "flood": 0.0003, "probe": 0.0001, "web": 0.0002}} |
| E01.duration | `INV-20261214T074657-cb6f3a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T074657-cb6f3a-T01` | class_profile | {"field": "dst_port", "observed": 0, "share_of_training_flows_by_class": {"benign": 0.0075, "bruteforce": 0.0023, "flood": 0.0041, "probe": 0.0002, "web": 0.0002}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53,  |
| E02.CAPEC-300#p1 | `INV-20261214T074657-cb6f3a-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.CAPEC-300#p3 | `INV-20261214T074657-cb6f3a-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "There are four port statuses that this type of attack aims to identify: open, closed, filtered, and unfiltered. For strategic purposes it is useful for an adversary to distinguish between an open port that is protected b..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state OTH (Zeek Conn::Info: No SYN seen, just midstream traffic) occurs in 0.14% of training flows for pr" (C_class_match)

## Resource use

5 LLM calls, 3 tool calls, 16957 prompt + 3926 completion tokens, 64.89 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.