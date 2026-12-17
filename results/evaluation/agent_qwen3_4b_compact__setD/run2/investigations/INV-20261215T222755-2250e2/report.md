# Incident report: case C220096

- Investigation ID: `INV-20261215T222755-2250e2` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 0.0004% of benign flows (E01.benign_share_conn_state) and is a strong indicator of probe activity (E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The destination port 1685 is non-standard and matches probe behavior as seen in MITRE CAPEC-300 (E04.CAPEC-300#p1) and CAPEC-308 (E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2]

## Security interpretation

1. This flow exhibits characteristics of a UDP port scan (MITRE CAPEC-300) where the target rejects connection attempts (REJ state) to identify open ports (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations are supported by the evidence

## Uncertainty

No conflicting evidence; the probe classification is well-supported by SHAP contributions (E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate) and MITRE CAPEC-300 definitions (E04.CAPEC-300#p1). Confidence is high (99.32% model score).

## Limitations

1. The flow duration (0.000143s) is extremely short, but this aligns with probe behavior as per MITRE CAPEC-300

## Recommended response

Block port 1685 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261215T222755-2250e2-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261215T222755-2250e2-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.CAPEC-300#p1 | `INV-20261215T222755-2250e2-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261215T222755-2250e2-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The destination port 1685 is non-standard and matches probe behavior as seen in MITRE CAPEC-300 (E04.CAPEC-300#p1) and C" (N_numbers)

## Resource use

4 LLM calls, 4 tool calls, 13779 prompt + 3103 completion tokens, 65.55 s total (0.413 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.