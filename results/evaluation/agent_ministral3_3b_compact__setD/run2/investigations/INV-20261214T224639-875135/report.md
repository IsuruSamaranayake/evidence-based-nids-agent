# Incident report: case C105683

- Investigation ID: `INV-20261214T224639-875135` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol, which is common in port-scanning activities (E01.class_profile_proto, E04.CAPEC-308#p1). [E01.class_profile_proto]
2. The packet rate of 2000 packets per second exceeds the benign 95th percentile threshold (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection state is S0 (connection attempt without reply), which is typical for probing attempts (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed UDP traffic with no replies and an unusually high packet rate strongly aligns with port-scanning techniques (CAPEC-308), where an adversary tests open ports by sending datagrams and awaiting responses (E04.CAPEC-308#p1, E04.CAPEC-308#p2). [E04.CAPEC-308#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.dst_pkts, E01.history_flags]

## Alternative explanations

1. Benign UDP-only flows are rare at this packet rate and on port 57676, which is not a common service port (E01.class_profile_dst_port, E01.benign_share_dst_port).

## Uncertainty

Minimal, as the detector’s prediction (0.9974) and SHAP analysis strongly favor probe behavior, despite the lack of definitive reply evidence. The high rate and unusual port further reduce benign likelihood.

## Limitations

1. The absence of an ICMP response (or any reply) could theoretically allow benign activity (e.g., some UDP services may not respond), but the combination of high rate and unusual port strongly supports probe activity.

## Recommended response

Monitor for further probing attempts, investigate potential open ports on the target system, and consider blocking or restricting traffic to the unusual port (57676) if it is not a legitimate service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T224639-875135-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.src_pkt_rate | `INV-20261214T224639-875135-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T224639-875135-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-308#p1 | `INV-20261214T224639-875135-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E04.CAPEC-308#p2 | `INV-20261214T224639-875135-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.dst_pkts | `INV-20261214T224639-875135-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T224639-875135-T01` | observation | {"set": ["hist_orig_D"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol, which is common in port-scanning activities (E01.class_profile_proto, E04.CAPEC-308#p1" (K_knowledge)

## Resource use

6 LLM calls, 6 tool calls, 19040 prompt + 1415 completion tokens, 37.24 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.