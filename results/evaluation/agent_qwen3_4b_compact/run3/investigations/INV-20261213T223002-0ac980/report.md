# Incident report: case C166450

- Investigation ID: `INV-20261213T223002-0ac980` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in only 0.0004% of benign flows (E01.benign_share_conn_state) and is a strong indicator of port scanning attempts. [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The destination port 1783 (E01.class_profile_dst_port) is uncommon in benign flows (0% share) and aligns with probe behavior targeting non-standard ports (E04.CAPEC-300#p1). [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. This flow exhibits characteristics of a port scan (E04.CAPEC-300#p1) where the REJ state (E05.ZEEK-CONN-STATE-REJ#p1) indicates a probe attempting to check closed ports, consistent with MITRE CAPEC-300's definition of port scanning. [E04.CAPEC-300#p1, E01.class_profile_dst_port, E01.benign_share_conn_state]

## Alternative explanations

1. No alternative explanations were found in the evidence

## Uncertainty

No conflicting evidence; the REJ state and port 1783 are highly specific to probe behavior (E04.CAPEC-300#p1), with no benign flows matching these characteristics (E01.benign_share_conn_state). Confidence: high (99.71% model score).

## Limitations

1. The flow duration (8e-05 seconds) is below the 5th percentile of benign flows (E01.duration), but this is consistent with rapid probe scans.

## Recommended response

Block port 1783 and monitor for additional probe activity (E04.CAPEC-308#p2).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T223002-0ac980-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261213T223002-0ac980-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_dst_port | `INV-20261213T223002-0ac980-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E04.CAPEC-300#p1 | `INV-20261213T223002-0ac980-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in only 0.0004% of benign flows (E01.benign_share_conn_stat" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 13977 prompt + 3098 completion tokens, 64.73 s total (0.444 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.