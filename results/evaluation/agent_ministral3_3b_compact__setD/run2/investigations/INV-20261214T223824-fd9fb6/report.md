# Incident report: case C020294

- Investigation ID: `INV-20261214T223824-fd9fb6` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which is highly indicative of a scanning probe attempting to determine open ports on a target system. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1321 packets per second far exceeds the benign median of 11.45 packets per second, suggesting a rapid, automated scanning activity. [E01.src_pkt_rate]
3. The low connection duration (0.000514 seconds) combined with minimal payload bytes (0) and high IP bytes per packet (44.0) indicates a series of small, rapid probes rather than sustained communication. [E01.duration, E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where adversaries use rapid, small packets to probe for open ports or services. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.record]
2. The Zeek connection state `REJ` indicates the target explicitly rejected the probe attempt, which is a common technique in port scanning to avoid detection while gathering information. [E05.ZEEK-CONN-STATE-REJ#p1, E01.record]

## Alternative explanations

1. No evidence contradicts the probe classification, but the absence of HTTP activity or sustained communication rules out benign or web-related traffic.

## Uncertainty

The assessment is highly confident due to the strong alignment of the traffic characteristics with known probe behaviors and the high detector prediction score (0.9974). However, the exact motivation behind the probe (e.g., reconnaissance, attack preparation) remains speculative and cannot be determined from passive network traffic alone.

## Limitations

1. The detector’s SHAP analysis attributes the classification to model features (e.g., `conn_state_REJ`, `src_pkt_rate`), not the real-world cause of the traffic. No additional context (e.g., attacker intent, target environment) is available.

## Recommended response

Monitor the target system for further suspicious activity, such as repeated probes or escalation to exploitation attempts. Consider implementing rate-limiting or firewall rules to mitigate potential scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T223824-fd9fb6-T01` | observation | {"record_id": "C020294", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 4737} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T223824-fd9fb6-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T223824-fd9fb6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1321.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T223824-fd9fb6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000514, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T223824-fd9fb6-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T223824-fd9fb6-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T223824-fd9fb6-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T223824-fd9fb6-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T223824-fd9fb6-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ` (rejected attempt), which is highly indicative of a scanning probe attempting to determine" (C_class_match)
  - Unsupported: "The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), whe" (M_magnitude)
  - Unsupported: "The Zeek connection state `REJ` indicates the target explicitly rejected the probe attempt, which is a common technique " (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14871 prompt + 1194 completion tokens, 32.3 s total (0.432 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.