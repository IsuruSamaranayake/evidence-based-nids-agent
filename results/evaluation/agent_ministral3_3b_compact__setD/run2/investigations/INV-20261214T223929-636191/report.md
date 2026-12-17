# Incident report: case C162181

- Investigation ID: `INV-20261214T223929-636191` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly unusual for benign TCP traffic, occurring in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1453 packets per second exceeds the benign 95th percentile (1182.0) by a significant margin (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The port 27853 is not a common benign port (0.0 share in benign reference flows) and is not listed among typical benign ports (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with port scanning techniques (CAPEC-300, CAPEC-308), where an adversary probes ports to determine service availability (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.class_profile_conn_state, E01.src_pkt_rate]
2. The high packet rate and rejected connection state (`REJ`) strongly suggest network service discovery (MITRE ATT&CK T1046), where attackers enumerate open ports (E04.ATTACK-T1046#p1). [E04.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ]

## Alternative explanations

1. Flooding could also explain the high packet rate, but lacks the targeted port probing and `REJ` state typical of scanning (E02.score_probe vs. E02.score_flood).

## Uncertainty

The port 27853 is unusual and may indicate either a legitimate but uncommon service or a false-positive in scanning detection. However, the detector’s high confidence (0.9974) and alignment with scanning mechanisms (CAPEC-300, T1046) strongly support probe activity. Additional context (e.g., port usage logs) would reduce uncertainty.

## Limitations

1. No historical context for port 27853 (uncommon in benign traffic), potentially reducing confidence in benign classification.

## Recommended response

Investigate the port 27853 for misconfiguration or scanning activity. Monitor for repeated probes on this port and correlate with other network events (e.g., firewall logs, IDS alerts).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T223929-636191-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T223929-636191-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1453.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.3, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T223929-636191-T01` | class_profile | {"field": "dst_port", "observed": 27853, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261214T223929-636191-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T223929-636191-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.class_profile_conn_state | `INV-20261214T223929-636191-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ATTACK-T1046#p1 | `INV-20261214T223929-636191-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T223929-636191-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T223929-636191-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1023, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14857 prompt + 1188 completion tokens, 32.21 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.