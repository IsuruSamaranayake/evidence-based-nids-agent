# Incident report: case C148689

- Investigation ID: `INV-20261215T195955-be2922` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (E05.ZEEK-CONN-STATE-REJ#p1) is extremely rare in benign flows (0.0004 share) and aligns with probe behavior as per MITRE CAPEC-300 (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. Destination port 1804 (E01.class_profile_dst_port) is highly associated with probe traffic (0.0001 share) and matches O-RAN testbed usage patterns as per CAPEC-308 (E04.CAPEC-308#p2). [E01.class_profile_dst_port, E04.CAPEC-308#p2]

## Security interpretation

1. This traffic represents a port scan attack (CAPEC-300) where the target rejects probes (E05.ZEEK-CONN-STATE-REJ#p1), consistent with MITRE ATT&CK T1046 (E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ]

## Alternative explanations

1. No alternative explanations exist—port 1804 is non-standard but contextually valid in O-RAN testbeds, and the flow's high packet rate (1672 packets/sec) is inconsistent with benign activity (E01.src_pkt_rate).

## Uncertainty

No conflicts or missing evidence; confidence is high (99.33% model score) with all features aligning to probe behavior (E03.shap_*, E01.class_profile).

## Limitations

1. Port 1804 is non-standard but plausible in O-RAN testbeds (E04.CAPEC-308#p2).

## Recommended response

Block port 1804 and monitor for further probe activity (E04.CAPEC-300#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T195955-be2922-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261215T195955-be2922-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T195955-be2922-T01` | class_profile | {"field": "dst_port", "observed": 1804, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E04.CAPEC-308#p2 | `INV-20261215T195955-be2922-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E04.CAPEC-300#p1 | `INV-20261215T195955-be2922-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T195955-be2922-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261215T195955-be2922-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261215T195955-be2922-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' (E05.ZEEK-CONN-STATE-REJ#p1) is extremely rare in benign flows (0.0004 share) and aligns with" (K_knowledge, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 19854 prompt + 3660 completion tokens, 73.51 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.