# Incident report: case C084354

- Investigation ID: `INV-20261214T095756-5607c0` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established but not terminated) aligns with the Zeek documentation and occurs in 71.75% of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
2. The UDP protocol usage (43.69% share of benign reference flows) and low packet/byte metrics (2 packets, 80 bytes sent) are consistent with benign traffic (E01.benign_share_proto, E01.src_pkts, E01.src_bytes). [E01.benign_share_proto, E01.src_pkts, E01.src_bytes]

## Security interpretation

1. The observed traffic lacks characteristics of a direct network flood (e.g., high packet volume or stateful SYN/ACK patterns), despite port 3478 being common in benign flows (E01.class_profile_dst_port). [E05.CAPEC-486#p1, E01.class_profile_dst_port]
2. The absence of HTTP activity (no GET methods, status errors, or file transfers) supports a benign interpretation, though the model’s SHAP analysis flags 'service= [E06.CAPEC-308#p1, E03.shap_service_-]

## Alternative explanations

1. The traffic could be a benign UDP-based service (e.g., STUN, IPTV) or a low-volume probe attempt, but insufficient evidence excludes a high-volume flood or malicious scanning (E02.score_benign, E02.score_flood).

## Uncertainty

The decision is uncertain due to conflicting SHAP contributions (e.g., opposing benign support from 'service=

## Limitations

1. Lack of high-volume traffic or stateful attack markers (e.g., SYN/ACK, reply packets) weakens flood classification.
2. The model’s prediction margin (0.5677 vs. 0.3135 for bruteforce) is narrow, and the 'service=

## Recommended response

Further investigation into the service/application using protocol analysis or additional context (e.g., application-layer inspection) is recommended to confirm benignity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T095756-5607c0-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T095756-5607c0-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_proto | `INV-20261214T095756-5607c0-T01` | benign_comparison | {"field": "proto", "observed": "udp", "share_of_benign_reference_flows": 0.4369} |
| E01.src_pkts | `INV-20261214T095756-5607c0-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T095756-5607c0-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 80, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 46.0, "position": "within benign 5-95% range"} |
| E05.CAPEC-486#p1 | `INV-20261214T095756-5607c0-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.class_profile_dst_port | `INV-20261214T095756-5607c0-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E06.CAPEC-308#p1 | `INV-20261214T095756-5607c0-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "An adversary engages in UDP scanning to gather information about UDP port status on the target system. UDP scanning methods involve sending a UDP datagram to the target port and looking for evidence that the port is clos..." |
| E03.shap_service_- | `INV-20261214T095756-5607c0-T03` | explanation | {"feature": "service_-", "value": 1, "contribution": -0.0212, "direction": "opposes", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The UDP protocol usage (43.69% share of benign reference flows) and low packet/byte metrics (2 packets, 80 bytes sent) a" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 19756 prompt + 1222 completion tokens, 35.87 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.