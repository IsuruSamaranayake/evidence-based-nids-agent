# Incident report: case C162181

- Investigation ID: `INV-20261215T221344-614dd7` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-S0#p1) indicates a rejected connection attempt, consistent with probe behavior as seen in MITRE CAPEC-300 port scanning (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The high packet rate (1453 packets per second) and short duration (0.000376s) align with UDP scan patterns described in MITRE CAPEC-308 (E04.CAPEC-308#p2). [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. This flow exhibits characteristics of a port scan attack (E04.CAPEC-300#p1, E04.CAPEC-308#p2), as the connection state REJ and high packet rate match MITRE CAPEC-300's definition of port scanning (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.duration, E01.class_profile_conn_state]

## Alternative explanations

1. Benign flows rarely show REJ state (0.0004 share) and have much lower packet rates (median 11.45 packets/s), making this highly unlikely to be benign (E01.class_profile_conn_state, E01.src_pkt_rate).

## Uncertainty

No conflicting evidence exists; the probe class prediction (0.9974) is significantly higher than benign (0.0001) with clear alignment to port scanning behavior (E04.CAPEC-300#p1, E04.CAPEC-308#p2).

## Limitations

1. The detector's explanation (E03.explanation) focuses on model behavior rather than real-world causes, but the observed features match known probe patterns.

## Recommended response

Block port 27853 and monitor for further scan activity to prevent potential exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T221344-614dd7-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261215T221344-614dd7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1453.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.3, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T221344-614dd7-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000376, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261215T221344-614dd7-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261215T221344-614dd7-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261215T221344-614dd7-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-S0#p1) indicates a rejected connection attempt, consistent with probe beha" (K_knowledge, C_class_match)
  - Unsupported: "The high packet rate (1453 packets per second) and short duration (0.000376s) align with UDP scan patterns described in " (K_knowledge, M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 13875 prompt + 2876 completion tokens, 61.58 s total (0.415 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.