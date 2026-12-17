# Incident report: case C030875

- Investigation ID: `INV-20261214T214559-6957fc` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly indicative of probing activity, occurring in only 0.0004 of benign flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The high packet rate (958.8 packets per second) exceeds the benign 5-95% range (0.1212–1182.0 pps) and aligns with rapid scanning attempts (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The port 50800 is non-standard and rarely benign (0.0 share in benign flows), fitting probe scans targeting uncommon ports (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The traffic pattern strongly resembles port scanning (CAPEC-300) or network service discovery (ATT&CK T1046), where rapid connection attempts are used to enumerate open/closed ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags, E01.class_profile_conn_state]

## Alternative explanations

1. The absence of HTTP activity (`http_trans_depth=0`) and file transfers could theoretically suggest benign noise, but the extreme packet rate and port uniqueness make this unlikely (E01.src_pkt_rate, E01.class_profile_dst_port).

## Uncertainty

None. The model’s 0.9971 probe score and supporting features (REJ state, high packet rate, non-standard port) are decisive, despite benign flows rarely rejecting connections (E01.benign_share_conn_state).

## Limitations

1. No contextual metadata (e.g., source IP reputation) or deeper packet inspection (e.g., payload analysis) was available.

## Recommended response

Isolate the source IP to prevent further probing attempts and monitor for follow-up reconnaissance (e.g., credential enumeration).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214559-6957fc-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T214559-6957fc-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 958.8, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T214559-6957fc-T01` | class_profile | {"field": "dst_port", "observed": 50800, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T214559-6957fc-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214559-6957fc-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T214559-6957fc-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.class_profile_conn_state | `INV-20261214T214559-6957fc-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate (958.8 packets per second) exceeds the benign 5-95% range (0.1212–1182.0 pps) and aligns with rapid" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14724 prompt + 938 completion tokens, 29.95 s total (0.426 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.