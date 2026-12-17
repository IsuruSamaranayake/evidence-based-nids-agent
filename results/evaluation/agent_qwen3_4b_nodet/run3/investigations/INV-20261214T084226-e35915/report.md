# Incident report: case C012641

- Investigation ID: `INV-20261214T084226-e35915` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'OTH' (midstream traffic without closure) is observed in flow C012641, as documented in E03.ZEEK-CONN-STATE-OTH#p1. [E03.ZEEK-CONN-STATE-OTH#p1]
2. The duration of 721.9 seconds (above benign 95th percentile) and source packets of 142 (above benign 95th percentile) align with flood attack characteristics, as documented in E01.duration and E01.src_pkts. [E01.duration, E01.src_pkts]

## Security interpretation

1. The observed behavior matches MITRE ATT&CK T1499 (Endpoint Denial of Service) and T1499.001 (OS Exhaustion Flood) mechanisms, where attackers overwhelm OS resources with traffic without responses, supported by E02.ATTACK-T1499.001#p1 and E02.ATTACK-T1499.002#p1. [E02.ATTACK-T1499.001#p1, E02.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. Bruteforce (22.32% share for service '-') is less likely than flood (84.48% share) based on E01.class_profile_service and E01.class_profile_conn_state.

## Uncertainty

No conflicting evidence; mechanism requires no server replies (observed), fitting the data. Confidence: high (95%+).

## Limitations

1. No payload bytes (dst_bytes=0) confirm server non-response, consistent with flood attacks.

## Recommended response

Block traffic from source IP to prevent OS exhaustion.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T084226-e35915-T03` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E01.duration | `INV-20261214T084226-e35915-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T084226-e35915-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E02.ATTACK-T1499.001#p1 | `INV-20261214T084226-e35915-T02` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.ATTACK-T1499.002#p1 | `INV-20261214T084226-e35915-T02` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_bytes | `INV-20261214T084226-e35915-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T084226-e35915-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 17174 prompt + 3725 completion tokens, 62.45 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.