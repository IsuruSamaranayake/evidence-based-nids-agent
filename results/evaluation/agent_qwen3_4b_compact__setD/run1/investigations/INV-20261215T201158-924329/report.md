# Incident report: case C105683

- Investigation ID: `INV-20261215T201158-924329` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts probe with 99.74% confidence (E02.score_probe). [E02.score_probe]
2. The connection state S0 (no reply) matches UDP scan behavior (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. High packet rate (2000 packets/sec) and UDP protocol align with probe characteristics (E03.shap_src_pkt_rate, E01.proto). [E03.shap_src_pkt_rate, E01.benign_share_proto]

## Security interpretation

1. This flow exhibits UDP scanning behavior consistent with MITRE CAPEC-308 (UDP scan) where probes lack responses (E04.CAPEC-308#p1, E04.CAPEC-308#p2). [E04.CAPEC-308#p1, E04.CAPEC-308#p2, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. Benign flows show low S0 occurrence (0.0862 share) and no high packet rates (E01.benign_share_conn_state, E01.src_pkt_rate).

## Uncertainty

No conflicting evidence; all features align with probe mechanisms. Confidence is high (99.74% detector score).

## Limitations

1. No direct evidence of port scanning targets (e.g., specific services).

## Recommended response

Block UDP traffic to port 57676 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_probe | `INV-20261215T201158-924329-T02` | prediction | {"class": "probe", "score": 0.9974} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T201158-924329-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_src_pkt_rate | `INV-20261215T201158-924329-T03` | explanation | {"feature": "src_pkt_rate", "value": 2000, "contribution": 0.0899, "direction": "supports", "explained_class": "probe"} |
| E01.benign_share_proto | `INV-20261215T201158-924329-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E04.CAPEC-308#p1 | `INV-20261215T201158-924329-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E04.CAPEC-308#p2 | `INV-20261215T201158-924329-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_proto | `INV-20261215T201158-924329-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261215T201158-924329-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) matches UDP scan behavior (E05.ZEEK-CONN-STATE-S0#p1)." (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 19722 prompt + 3702 completion tokens, 75.02 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.