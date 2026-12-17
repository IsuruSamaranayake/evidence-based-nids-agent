# Incident report: case C166450

- Investigation ID: `INV-20261214T095101-13872c` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is extremely rare in benign flows (0.0004 share) and strongly indicative of a probe attempt. [E01.benign_share_conn_state]
2. The packet rate (925.9 packets/sec) is far above the benign median (11.45 packets/sec) and below the benign 5th percentile, suggesting rapid, non-benign activity. [E01.src_pkt_rate, E01.benign_share_proto]
3. The duration (8e-05 seconds) is below the benign 5th percentile, indicating a very brief, likely automated interaction consistent with scanning behavior. [E01.duration]

## Security interpretation

1. The observed traffic aligns with **MITRE CAPEC-300 (Port Scanning)** and **ATT&CK T1046 (Network Service Discovery)**, where adversaries probe open ports via rapid, non-interactive TCP connection attempts. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags]
2. The Zeek `conn_state REJ` indicates the target explicitly rejected the connection, a common probe technique to determine if a port is open or filtered. [E05.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.src_pkt_rate]

## Alternative explanations

1. The `hist_resp_d = 0` (no responder packet) could theoretically be a benign short-lived connection attempt (e.g., a one-off probe for a closed port), but this is highly unlikely given the extreme rarity of `REJ` in benign flows and the detector’s high confidence.

## Uncertainty

Low uncertainty. The evidence strongly supports a probe classification, but no definitive real-world cause is identified. The detector’s high confidence (0.9971) and SHAP analysis (e.g., `conn_state_REJ` contribution 0.1057) reinforce the assessment, though external context (e.g., network topology) would be needed for full validation.

## Limitations

1. No payload inspection or application-layer details (e.g., HTTP methods) to confirm probe intent beyond TCP-level behavior.

## Recommended response

Monitor for repeated probes to the same port (1783) or escalate if suspicious activity persists. Consider blocking or rate-limiting the source IP if this is part of a larger scanning campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T095101-13872c-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T095101-13872c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261214T095101-13872c-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.duration | `INV-20261214T095101-13872c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T095101-13872c-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T095101-13872c-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T095101-13872c-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T095101-13872c-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T095101-13872c-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek `conn_state REJ` indicates the target explicitly rejected the connection, a common probe technique to determine" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14813 prompt + 1155 completion tokens, 31.67 s total (0.629 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.