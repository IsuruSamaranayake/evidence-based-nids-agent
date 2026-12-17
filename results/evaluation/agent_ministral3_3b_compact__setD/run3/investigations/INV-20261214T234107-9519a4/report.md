# Incident report: case C088202

- Investigation ID: `INV-20261214T234107-9519a4` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1876 packets per second exceeds the benign 95th percentile (1182.0 packets/sec) by a significant margin (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The port 8583 is targeted, which is commonly used in port scanning attempts (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), indicating an adversary is probing for open services (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags]

## Alternative explanations

1. The port 8583 alone could theoretically be a legitimate service (e.g., Spring Boot), but the combination of high packet rate, rejected state, and Zeek `REJ` flags strongly contradicts benign use (E01.bytes_per_src_pkt, E03.shap_conn_state_REJ).

## Uncertainty

No conflicting evidence exists, but the extremely brief duration (6.6e-05 seconds) and the detector’s high confidence (0.9974) suggest this is a deliberate probe rather than a random benign flow. However, the model’s SHAP values attribute the classification to statistical patterns rather than real-world intent, so a purely technical assessment is used.

## Limitations

1. E01.duration
2. E01.src_pkt_rate

## Recommended response

Isolate the source IP and monitor for further scanning activity. Investigate if this port (8583) is a known target for legitimate services or if it should be blocked based on network policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T234107-9519a4-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T234107-9519a4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1876.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T234107-9519a4-T01` | class_profile | {"field": "dst_port", "observed": 8583, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T234107-9519a4-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234107-9519a4-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T234107-9519a4-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14803 prompt + 1037 completion tokens, 31.34 s total (0.506 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.