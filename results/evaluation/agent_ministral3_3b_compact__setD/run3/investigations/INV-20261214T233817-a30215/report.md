# Incident report: case C162181

- Investigation ID: `INV-20261214T233817-a30215` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly unusual for benign TCP traffic (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1). [E01.benign_share_conn_state]
2. The packet rate of 1453 packets per second exceeds the benign 95th percentile (1182.0 packets/s) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The destination port (27853) is non-standard and does not align with common benign ports (e.g., 53, 443, 80) (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The traffic pattern aligns with port scanning techniques (CAPEC-300, CAPEC-308) where rapid connection attempts to non-standard ports are common (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]
2. The detector’s high confidence (score 0.9974) in the `probe` class is supported by SHAP analysis, particularly the contribution of `conn_state=REJ` and `src_pkt_rate` (E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E04.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. Flooding could theoretically generate high packet rates, but lacks a specific target port or rejection state (E02.score_flood, E01.class_profile_dst_port).

## Uncertainty

None. The evidence is consistent across multiple sources (Zeek connection state, packet rate, port selection, and detector SHAP contributions), with no conflicting benign patterns observed. The decision is based on strong, corroborated indicators.

## Limitations

1. The detector’s SHAP analysis explains the model’s confidence but does not confirm the real-world intent behind the probing (e.g., whether it was malicious or a legitimate test).

## Recommended response

Monitor the target port (27853) for further probing activity and investigate if this is part of a broader scanning campaign. Consider blocking the source IP if malicious intent is suspected.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T233817-a30215-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T233817-a30215-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1453.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.3, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T233817-a30215-T01` | class_profile | {"field": "dst_port", "observed": 27853, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261214T233817-a30215-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T233817-a30215-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.dst_pkts | `INV-20261214T233817-a30215-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T233817-a30215-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1046#p1 | `INV-20261214T233817-a30215-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T233817-a30215-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T233817-a30215-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1023, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T233817-a30215-T03` | explanation | {"feature": "src_pkt_rate", "value": 1453.0, "contribution": 0.0436, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14774 prompt + 1136 completion tokens, 31.92 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.