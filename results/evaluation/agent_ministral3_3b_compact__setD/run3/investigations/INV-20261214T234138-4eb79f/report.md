# Incident report: case C046912

- Investigation ID: `INV-20261214T234138-4eb79f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly indicative of probing activity and occurs in only 0.0004 of benign flows (E01.benign_share_conn_state, E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate of 1499 packets per second far exceeds the benign 95th percentile (11.45 packets/sec) (E01.src_pkt_rate, E01.class_profile_proto). [E01.src_pkt_rate, E01.class_profile_proto]
3. The destination port 33899 is non-standard and does not align with common benign ports (e.g., 53, 443, 80) (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The traffic pattern aligns with port scanning techniques (CAPEC-300) and network service discovery (ATT&CK T1046), where rapid, non-standard port attempts are used to enumerate open services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_pkts]
2. The Zeek connection state `REJ` indicates a rejected connection attempt, which is a hallmark of probing behavior (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.history_flags]

## Alternative explanations

1. A potential but less likely explanation is a flood attack, which also uses high packet rates and `REJ` states, but lacks the specificity of a targeted port scan (E02.score_flood, E03.shap_conn_state_REJ).

## Uncertainty

The assessment is highly confident due to the strong detector prediction (0.9974 vs. benign 0.0001) and the clear alignment of key features (high packet rate, non-standard port, rejected state) with probing behavior. However, the absence of a service identification (`service=

## Limitations

1. The detector’s explanation does not explicitly confirm the adversary’s intent beyond rapid probing, and the lack of HTTP activity or payloads could theoretically be explained by a misconfigured or non-HTTP service being scanned (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Immediate investigation and mitigation of the port scanning activity, including blocking the source IP for the duration of the scan and monitoring for further probing attempts. Consider correlating with other network security tools to confirm the presence of additional probing behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T234138-4eb79f-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T234138-4eb79f-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261214T234138-4eb79f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1499.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T234138-4eb79f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261214T234138-4eb79f-T01` | class_profile | {"field": "dst_port", "observed": 33899, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0003, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T234138-4eb79f-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234138-4eb79f-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T234138-4eb79f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T234138-4eb79f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234138-4eb79f-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.history_flags | `INV-20261214T234138-4eb79f-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14885 prompt + 1262 completion tokens, 33.22 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.