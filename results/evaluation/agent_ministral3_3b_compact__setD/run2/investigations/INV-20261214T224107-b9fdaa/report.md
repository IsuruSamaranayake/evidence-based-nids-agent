# Incident report: case C049393

- Investigation ID: `INV-20261214T224107-b9fdaa` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, indicating a rejected connection attempt, which is characteristic of port-scanning probes where the target explicitly denies access. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate (`src_pkt_rate = 1711 packets/sec`) is significantly above the benign 95th percentile, suggesting rapid, sporadic traffic typical of scanning activities. [E01.src_pkt_rate]
3. The absence of payload bytes (`src_bytes = 0`, `dst_bytes = 0`) aligns with passive scanning techniques, such as SYN scans or SYN floods, where packets lack meaningful data. [E01.src_bytes, E01.dst_bytes]
4. The brief connection duration (`0.000169s`) is below the benign 5th percentile, indicating a transient, isolated event consistent with a scanning probe rather than a sustained communication. [E01.duration]

## Security interpretation

1. The observed traffic pattern strongly resembles port-scanning behavior, as described in CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.src_pkt_rate, E01.src_bytes]
2. The Zeek history flags (`hist_orig_S` and `hist_resp_r`) confirm that the connection was initiated by the originator and explicitly rejected by the target, reinforcing the probe hypothesis. [E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S1#p1, E01.history_flags]

## Alternative explanations

1. While flood traffic could also exhibit high packet rates, the brief duration and rejected connection state (`REJ`) are more characteristic of scanning probes than persistent flooding.

## Uncertainty

Minimal, as the detector’s high confidence score (0.9973) and the alignment of multiple features (packet rate, connection state, absence of payloads) strongly support the classification. However, the lack of additional context (e.g., IP reputation, geolocation) prevents full certainty about the attacker’s intent or the specific scanning technique used.

## Limitations

1. The evidence relies on Zeek’s connection state and packet rate metrics, which may not capture all nuances of scanning techniques (e.g., stealthy probes). No contextual metadata (e.g., IP reputation, user activity) was available to corroborate the classification.

## Recommended response

Monitor the target IP for repeated scanning attempts on other ports. Investigate whether this activity aligns with known scanning campaigns or internal misconfigurations. Consider blocking the source IP if it is part of a larger scanning pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T224107-b9fdaa-T01` | observation | {"record_id": "C049393", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2288} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224107-b9fdaa-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T224107-b9fdaa-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1711.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T224107-b9fdaa-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T224107-b9fdaa-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T224107-b9fdaa-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000169, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224107-b9fdaa-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224107-b9fdaa-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T224107-b9fdaa-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.history_flags | `INV-20261214T224107-b9fdaa-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ`, indicating a rejected connection attempt, which is characteristic of port-scanning probes" (C_class_match)
  - Unsupported: "The Zeek history flags (`hist_orig_S` and `hist_resp_r`) confirm that the connection was initiated by the originator and" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14938 prompt + 1338 completion tokens, 33.66 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.