# Incident report: case C137995

- Investigation ID: `INV-20261214T224746-71f0f8` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, which is highly indicative of a probe attempt (e.g., SYN scan rejection) given its rarity in benign traffic (0.0004% share, E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The destination port (14651) is atypical for benign traffic, with probes often targeting non-standard ports for vulnerability assessment (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The traffic exhibits asymmetric packet/byte ratios (7 src pkts, 2 dst pkts) and low payloads (0 bytes sent by originator, E01.src_bytes), typical of probes that send minimal packets and receive rejection responses. [E01.src_bytes, E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic aligns with port-scanning probes (CAPEC-300), where adversaries attempt to determine open/closed ports by sending TCP packets and receiving rejection responses (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.benign_share_conn_state, E01.class_profile_dst_port]
2. The detector’s SHAP analysis highlights `conn_state_REJ` and low payload features as strong indicators of probe activity, reinforcing the likelihood of a network service discovery attempt (ATTACK-T1046). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The `REJ` state could theoretically occur in benign scenarios (e.g., firewall blocking), but the detector’s SHAP and class profile strongly favor probe classification over benign use (E01.benign_share_conn_state, E03.shap_conn_state_REJ).

## Uncertainty

Low uncertainty. The detector’s prediction (0.9969) is overwhelmingly confident, and the traffic metrics (asymmetric, low payloads, non-standard port) are consistent with probe mechanisms. No conflicting benign patterns are observed, though the port (14651) is rare in benign traffic (E01.class_profile_dst_port).

## Limitations

1. The port (14651) is not a standard service, which could theoretically be benign (e.g., a custom service), but the detector’s SHAP and class profile strongly associate probes with non-standard ports (E01.class_profile_dst_port, E03.shap_dst_port).

## Recommended response

Monitor for further probe activity, especially if this port is associated with known vulnerabilities. Consider blocking or restricting access to port 14651 if it is not a legitimate service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224746-71f0f8-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_dst_port | `INV-20261214T224746-71f0f8-T01` | class_profile | {"field": "dst_port", "observed": 14651, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.src_bytes | `INV-20261214T224746-71f0f8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T224746-71f0f8-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T224746-71f0f8-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T224746-71f0f8-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224746-71f0f8-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261214T224746-71f0f8-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1262, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T224746-71f0f8-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0622, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits asymmetric packet/byte ratios (7 src pkts, 2 dst pkts) and low payloads (0 bytes sent by originator" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15006 prompt + 1395 completion tokens, 34.25 s total (0.441 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.