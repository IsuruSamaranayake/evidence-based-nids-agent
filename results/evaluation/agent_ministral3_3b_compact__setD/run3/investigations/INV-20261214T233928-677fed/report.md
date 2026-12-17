# Incident report: case C042335

- Investigation ID: `INV-20261214T233928-677fed` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is 'REJ' (rejected attempt), which is highly atypical for benign traffic (occurs in only 0.0004 of benign reference flows per E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1802 packets per second exceeds the benign 95th percentile (1182.0 packets per second) by a significant margin, per E01.src_pkt_rate. [E01.src_pkt_rate]
3. The connection duration of 0.00011 seconds is below the benign 5th percentile (0.000422 seconds), per E01.duration. [E01.duration]

## Security interpretation

1. The observed traffic aligns with port scanning techniques, as described in CAPEC-300 (Port Scanning) and CAPEC-308 (UDP Scan), per E04.CAPEC-300#p1 and E04.CAPEC-308#p2. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.duration, E01.history_flags]
2. The rapid, short-lived connection attempt and rejection by the target strongly suggests an automated probe for open ports, supported by Zeek’s `REJ` state documentation per E05.ZEEK-CONN-STATE-REJ#p1. [E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.duration, E01.history_flags]

## Alternative explanations

1. The detector’s second-highest score (0.1032) for the 'flood' class could theoretically apply, but this traffic lacks the multi-port, prolonged activity typical of flooding (per E01.src_pkt_rate and E01.dst_port).

## Uncertainty

No conflicting evidence exists, but the extremely short duration and single port (1) are less common in real-world scanning scenarios. The detector’s confidence (0.8936) is high, but real-world scanning may involve additional steps (e.g., SYN floods, multi-port probing).

## Limitations

1. E01.dst_port=1 is an uncommon port for scanning, though not impossible.

## Recommended response

Isolate the source IP and monitor for additional scanning activity. Investigate whether this is part of a larger port-scanning campaign or a one-off probe.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T233928-677fed-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T233928-677fed-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T233928-677fed-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00011, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T233928-677fed-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T233928-677fed-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.history_flags | `INV-20261214T233928-677fed-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T233928-677fed-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The rapid, short-lived connection attempt and rejection by the target strongly suggests an automated probe for open port" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14826 prompt + 1153 completion tokens, 31.89 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.