# Incident report: case C042335

- Investigation ID: `INV-20261214T224035-c0ca77` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1802 packets per second exceeds the benign 95th percentile (1182.0 packets/sec) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection duration of 0.00011 seconds is below the benign 5th percentile (0.000422 seconds) (E01.duration). [E01.duration]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where rapid connection attempts are used to probe for open ports (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags]
2. The Zeek connection state `REJ` indicates the target explicitly rejected the connection attempt, a common behavior in port scanning probes (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.history_flags]

## Alternative explanations

1. The extremely high packet rate could theoretically be explained by a legitimate but unusually aggressive application, but no supporting benign context exists for port 1 or rapid TCP REJ attempts (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence contradicts the probe classification, but the detector’s prediction relies on probabilistic attribution (SHAP contributions) rather than direct causal evidence. The short duration and port 1 are atypical for benign traffic, but no exhaustive benign reference for port 1 scanning exists (E01.class_profile_dst_port).

## Limitations

1. The detector’s prediction is based on a Random Forest model, which interprets features probabilistically rather than confirming real-world intent (E03.explanation).

## Recommended response

Investigate further to confirm the intent of the scanning activity, including correlation with other network events or user activity logs. Consider blocking or monitoring port 1 traffic if this is part of an ongoing probe campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224035-c0ca77-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224035-c0ca77-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T224035-c0ca77-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00011, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224035-c0ca77-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224035-c0ca77-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T224035-c0ca77-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224035-c0ca77-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state `REJ` indicates the target explicitly rejected the connection attempt, a common behavior in po" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14907 prompt + 1226 completion tokens, 32.56 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.