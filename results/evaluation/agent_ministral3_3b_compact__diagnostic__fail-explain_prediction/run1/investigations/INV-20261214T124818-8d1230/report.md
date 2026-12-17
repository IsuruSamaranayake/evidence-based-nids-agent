# Incident report: case C012641

- Investigation ID: `INV-20261214T124818-8d1230` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 721.9 seconds exceeds the benign 95th percentile of 225.4 seconds (E01.duration). [E01.duration]
2. The originator sent 142 packets, which is above the benign 95th percentile of 132 packets (E01.src_pkts). [E01.src_pkts]
3. The connection state 'OTH' (no SYN packet detected) suggests midstream traffic, which is uncommon for benign flows (E06.ZEEK-CONN-STATE-OTH#p1). [E06.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. The long duration and high packet volume align with MITRE ATT&CK T1499 (Endpoint Denial of Service) techniques, such as OS or Service Exhaustion Floods (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.duration, E01.src_pkts]
2. The absence of payload bytes (E01.src_bytes) and benign-like packet rate (E01.src_pkts) suggest the traffic may be benign noise or an incomplete attack attempt. [E05.ATTACK-T1110#p1, E01.src_bytes, E01.src_pkt_rate]

## Alternative explanations

1. The 'unknown_transport' protocol and service='-' could indicate benign background traffic or misidentified legitimate services.
2. The low packet rate (0.1967 packets/sec) is within benign percentiles, but the high packet volume alone is insufficient to rule out a flood attack definitively.

## Uncertainty

The assessment is uncertain due to conflicting signals: while the duration and packet volume suggest a potential flood attack, the lack of payload activity and benign packet rate raise doubts. The detector’s confidence (0.4211 for benign vs. 0.3571 for bruteforce) is marginal, and the 'unknown_transport' and conn_state='OTH' may indicate incomplete or benign noise. **Human review is required** to resolve ambiguity.

## Limitations

1. UNAVAILABLE REQUIRED EVIDENCE: explain_prediction (tool disabled by configuration)

## Recommended response

Conduct manual inspection of the connection logs and packet captures to verify if this is a legitimate long-lived connection, a partial flood attempt, or benign noise. Consider cross-referencing with internal monitoring systems for additional context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T124818-8d1230-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 721.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T124818-8d1230-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 142, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 95.1, "position": "above benign 95th percentile"} |
| E06.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T124818-8d1230-T06` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T124818-8d1230-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T124818-8d1230-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T124818-8d1230-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_bytes | `INV-20261214T124818-8d1230-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T124818-8d1230-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.1967, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 10.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 7 tool calls, 28855 prompt + 1835 completion tokens, 44.95 s total (0.068 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.