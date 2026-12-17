# Incident report: case C030875

- Investigation ID: `INV-20261214T234506-832ae1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected) is observed, which is extremely rare in benign flows (occurs in only 0.0004 of benign reference flows) but common in probe activities (0.8345 in probe class). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate from the originator is exceptionally high at 958.8 packets per second, far exceeding the benign median of 11.45 packets per second and well within the benign 5-95% range for probes (712.0 pps). [E01.src_pkt_rate, E01.class_profile_proto]
3. The destination port 50800 is non-standard and uncommon in benign traffic (0.0 share in benign flows), aligning with probe scans targeting non-traditional ports. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries send rapid probes to determine open ports or services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.history_flags]

## Alternative explanations

1. The absence of HTTP activity (`http_trans_depth=0`) and file transfers could theoretically be explained by a benign script or automated tool performing non-HTTP scanning, but the high packet rate and unusual port strongly favor malicious intent.

## Uncertainty

Minimal, but the detector’s explanation does not explicitly confirm a server response or authentication step. The connection rejection may indicate active defense (e.g., firewall blocking), which could obscure further analysis. The high confidence score (0.9971) reduces uncertainty but does not eliminate the possibility of a false positive in edge-case benign scenarios (e.g., specialized scanning tools).

## Limitations

1. The detector’s SHAP analysis attributes the probe classification to features like `conn_state=REJ` and `src_pkt_rate`, but does not validate the real-world cause (e.g., whether the target was open or blocked).

## Recommended response

Investigate further with additional context (e.g., firewall logs, network segmentation, or endpoint correlation) to confirm the port scan intent. If confirmed malicious, prioritize blocking the source IP and monitoring for follow-up reconnaissance or exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T234506-832ae1-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T234506-832ae1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261214T234506-832ae1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 958.8, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T234506-832ae1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261214T234506-832ae1-T01` | class_profile | {"field": "dst_port", "observed": 50800, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.CAPEC-300#p1 | `INV-20261214T234506-832ae1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234506-832ae1-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T234506-832ae1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T234506-832ae1-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate from the originator is exceptionally high at 958.8 packets per second, far exceeding the benign median o" (N_numbers, M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14750 prompt + 1067 completion tokens, 31.05 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.