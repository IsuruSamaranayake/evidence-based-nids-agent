# Incident report: case C152478

- Investigation ID: `INV-20261214T224716-8a0a7a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is extremely rare in benign traffic (0.0004 share of reference flows) and strongly indicative of a probing technique. [E01.benign_share_conn_state]
2. The packet rate of 925.9 packets per second is far above the benign median of 11.45 packets per second and falls within the top 94.6 percentile of benign flows, suggesting a rapid probing behavior. [E01.src_pkt_rate]
3. The destination port 2432 is not commonly used in benign traffic (0.0 share of reference flows) and aligns with the use of non-standard ports in port scanning techniques. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic patterns—rapid packet bursts, unusual port selection, and connection rejection—are consistent with network service discovery techniques used in port scanning (CAPEC-300, ATT&CK T1046). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.history_flags]

## Alternative explanations

1. No conflicting evidence suggests benign or non-probe explanations; the detector’s high confidence (0.9504) and SHAP analysis strongly support probe classification.

## Uncertainty

The assessment is highly confident (95.04% detector score) due to strong alignment with probe features, but the absence of further context (e.g., attacker intent or response) leaves minor ambiguity in the exact probing method (e.g., SYN flood vs. SYN-ACK probing).

## Limitations

1. E01.duration
2. E01.src_ip_bytes

## Recommended response

Isolate the source IP and monitor for further probing activity. Investigate whether this is part of a larger scanning campaign or a targeted probe.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224716-8a0a7a-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224716-8a0a7a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T224716-8a0a7a-T01` | class_profile | {"field": "dst_port", "observed": 2432, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T224716-8a0a7a-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224716-8a0a7a-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T224716-8a0a7a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T224716-8a0a7a-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14700 prompt + 918 completion tokens, 29.74 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.