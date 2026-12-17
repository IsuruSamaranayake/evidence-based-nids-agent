# Incident report: case C040035

- Investigation ID: `INV-20261214T095456-28b89c` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.000374s) is below the benign 5th percentile, indicating an abnormally brief interaction. [E01.duration]
2. The packet rate (24020 packets per second) exceeds the benign 95th percentile, suggesting rapid, non-interactive traffic. [E01.src_pkt_rate]
3. The connection state 'SF' (established but not terminated) aligns with normal traffic patterns but lacks definitive indicators of malicious intent. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The high packet rate and low payload bytes are consistent with credential guessing attempts (MITRE ATT&CK T1110.001), where adversaries attempt repeated, rapid logins. [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.dst_bytes, E01.history_flags]
2. The traffic could also represent a port-scanning attempt (MITRE CAPEC-300), where adversaries probe open ports for vulnerabilities, particularly on port 8080. [E06.CAPEC-300#p1, E06.ATTACK-T1046#p1, E01.dst_pkts, E01.src_pkt_rate, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be benign if it represents a very fast, low-volume interaction (e.g., a quick API call or a specialized service).
2. The model’s prediction leans toward bruteforce due to packet rate and responder flags, but probe-related mechanisms (e.g., SYN probes) are equally plausible.

## Uncertainty

The evidence is conflicting and insufficient to definitively classify the traffic. While the high packet rate and responder flags support bruteforce, the lack of HTTP errors or authentication flags weakens this claim. Port 8080’s commonality in scanning does not exclude probe-related activity. **Human review is recommended** to resolve ambiguity.

## Limitations

1. The model’s SHAP analysis attributes contributions to features like `bytes_per_dst_pkt` and `hist_resp_d`, but these do not definitively distinguish between bruteforce and probe.
2. Missing evidence for authentication attempts (e.g., `AUTH` flags in Zeek history) rules out web-based brute-forcing but does not rule out TCP-based scanning.

## Recommended response

Monitor the connection closely for additional traffic patterns (e.g., repeated failed logins or port-scanning probes). If further evidence emerges, reassess with updated data.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T095456-28b89c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T095456-28b89c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261214T095456-28b89c-T01` | observation | {"record_id": "C040035", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T095456-28b89c-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T095456-28b89c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T095456-28b89c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.dst_bytes | `INV-20261214T095456-28b89c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T095456-28b89c-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E06.CAPEC-300#p1 | `INV-20261214T095456-28b89c-T06` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E06.ATTACK-T1046#p1 | `INV-20261214T095456-28b89c-T06` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T095456-28b89c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T095456-28b89c-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.000374s) is below the benign 5th percentile, indicating an abnormally brief interaction." (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20343 prompt + 1531 completion tokens, 38.38 s total (0.65 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.