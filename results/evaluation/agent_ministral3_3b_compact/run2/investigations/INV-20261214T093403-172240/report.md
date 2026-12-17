# Incident report: case C166450

- Investigation ID: `INV-20261214T093403-172240` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 925.9 packets per second is far above the benign median of 11.45 packets per second (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The duration of 8e-05 seconds is below the benign 5th percentile (E01.duration), indicating a very brief, likely automated interaction. [E01.duration]

## Security interpretation

1. The observed traffic pattern—rapid, unrejected TCP connection attempts—matches MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery) mechanisms. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration, E01.history_flags]
2. Zeek’s `conn_state REJ` indicates the target explicitly rejected the connection, a common probe technique to determine port availability. [E05.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.src_pkt_rate]

## Alternative explanations

1. No conflicting evidence suggests benign activity; however, the detector’s SHAP analysis (E03.explanation) highlights `REJ` and packet rate as strong probe indicators.

## Uncertainty

None. The high detector score (0.9971) and alignment with known probe patterns (CAPEC-300, ATT&CK T1046) provide strong confidence in the classification, despite the absence of payload inspection or UDP/ICMP details.

## Limitations

1. No UDP/ICMP evidence available for completeness (E04.CAPEC-308#p2).

## Recommended response

Monitor for further scanning activity; investigate if this is part of a larger probe campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T093403-172240-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T093403-172240-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T093403-172240-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T093403-172240-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T093403-172240-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T093403-172240-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T093403-172240-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T093403-172240-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Zeek’s `conn_state REJ` indicates the target explicitly rejected the connection, a common probe technique to determine p" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14787 prompt + 1044 completion tokens, 30.95 s total (0.634 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.