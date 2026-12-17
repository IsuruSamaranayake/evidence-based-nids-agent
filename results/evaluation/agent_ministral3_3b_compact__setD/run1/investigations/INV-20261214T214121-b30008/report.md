# Incident report: case C148689

- Investigation ID: `INV-20261214T214121-b30008` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is extremely rare in benign traffic (0.0004 share according to E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1672 packets per second exceeds the benign 95th percentile (1182.0 packets per second) according to E01.src_pkt_rate. [E01.src_pkt_rate]
3. The short connection duration (0.000196 seconds) is below the benign 5th percentile (0.000422 seconds) according to E01.duration. [E01.duration]

## Security interpretation

1. The observed traffic aligns with port scanning techniques (CAPEC-300#p1, CAPEC-308#p2) involving rapid, low-payload probes to determine open ports. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.bytes_per_src_pkt]
2. The MITRE ATT&CK technique T1046 (Network Service Discovery) describes adversaries scanning for services, consistent with the high packet rate and rejected connection state. [E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags]

## Alternative explanations

1. The port 1804 is uncommon for scanning (most common ports: 53, 443, 80), which could imply a non-targeted probe if this port is not a known service in the environment.
2. The detector’s prediction is highly confident (0.9933), but the port’s specificity may introduce uncertainty if it is not a legitimate target.

## Uncertainty

The decision is highly confident (detector score 0.9933) but depends on whether port 1804 is a known service. If it is not, the probe may be non-targeted, requiring further investigation to confirm the intent. The absence of other attack signatures (e.g., flood traffic, web activity) strengthens the probe classification but does not eliminate the possibility of a false positive if the port is irrelevant.

## Limitations

1. E01.dst_port=1804 lacks contextual service mapping to validate target relevance.

## Recommended response

Investigate whether port 1804 is a known service in the network. If confirmed as a legitimate port, escalate as a probe attack. If not, monitor for follow-up activity or reclassify as benign if no further suspicious behavior is observed.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214121-b30008-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T214121-b30008-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T214121-b30008-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000196, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T214121-b30008-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T214121-b30008-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.bytes_per_src_pkt | `INV-20261214T214121-b30008-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.3, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1046#p1 | `INV-20261214T214121-b30008-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T214121-b30008-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14859 prompt + 1218 completion tokens, 32.7 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.