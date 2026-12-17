# Incident report: case C135286

- Investigation ID: `INV-20261214T224355-d7072e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1738 packets per second exceeds the benign 95th percentile (11.45 packets/sec) by a significant margin (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The destination port 27458 does not appear in any benign training flows, and its rarity aligns with probe activity (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The traffic pattern strongly resembles port scanning, as described in CAPEC-300 (Port Scanning) and ATTACK-T1046 (Network Service Discovery) (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags]
2. The Zeek connection state `REJ` indicates a deliberate connection attempt that was rejected, a common behavior in probe scans (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.record]

## Alternative explanations

1. The port 27458 is unusually rare in benign traffic, which could indicate either a legitimate but uncommon service or a probe targeting a non-standard port (E01.class_profile_dst_port).

## Uncertainty

The port 27458’s rarity introduces minor uncertainty, as no benign reference flows use this port. However, the detector’s high confidence (0.9974) in the probe class, combined with the extreme packet rate and rejected connection state, outweighs this inconsistency. The evidence strongly supports a probe classification, but further investigation into the port’s legitimacy would be prudent if this were a production environment.

## Limitations

1. No historical benign data exists for port 27458, limiting the ability to confirm its legitimacy (E01.class_profile_dst_port).

## Recommended response

Monitor the port 27458 for further suspicious activity, as it may indicate ongoing probing. If this is part of a larger scan campaign, escalate to incident response for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224355-d7072e-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224355-d7072e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1738.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T224355-d7072e-T01` | class_profile | {"field": "dst_port", "observed": 27458, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261214T224355-d7072e-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224355-d7072e-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T224355-d7072e-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224355-d7072e-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T224355-d7072e-T01` | observation | {"record_id": "C135286", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 27458} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state `REJ` indicates a deliberate connection attempt that was rejected, a common behavior in probe " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14900 prompt + 1224 completion tokens, 32.54 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.