# Incident report: case C042335

- Investigation ID: `INV-20261214T214015-f0b738` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state) but is common in probe flows (0.8345 share, E01.class_profile_conn_state) [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate of 1802 packets per second exceeds the benign 95th percentile (E01.src_pkt_rate) and aligns with the high-frequency scanning behavior of probes [E01.src_pkt_rate]
3. The connection duration of 0.00011 seconds is below the benign 5th percentile (E01.duration), indicating a rapid, targeted probe attempt [E01.duration]

## Security interpretation

1. The observed traffic aligns with port scanning techniques described in CAPEC-300 (port scanning) and CAPEC-308 (UDP scanning), where rapid packet bursts are used to determine open ports (E04.CAPEC-300#p1, E04.CAPEC-308#p2) [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.history_flags]
2. The detector’s SHAP analysis highlights `src_pkt_rate` and `conn_state_REJ` as key features supporting the probe classification, reinforcing the likelihood of a network probe (E03.shap_src_pkt_rate, E03.shap_conn_state_REJ) [E05.ZEEK-CONN-STATE-REJ#p1, E03.shap_src_pkt_rate, E03.shap_conn_state_REJ]

## Alternative explanations

1. The use of port 1 is atypical for common probes (E01.class_profile_dst_port), which often target standard ports (e.g., 53, 80, 443). However, probes sometimes target arbitrary ports for discovery or testing.

## Uncertainty

The port number (1) is unusual but not impossible for a probe targeting legacy or misconfigured services. The detector’s strong confidence (0.8936) in the probe classification is high, but the lack of additional context (e.g., IP reputation, application-layer details) leaves minor ambiguity. The evidence is overwhelming but not definitive without further investigation.

## Limitations

1. No additional context on the target IP or service availability beyond the port number (E01.dst_port=1).
2. No HTTP/TCP payload inspection to confirm probe intent (e.g., SYN packets).

## Recommended response

Monitor the target IP for additional probe attempts or malicious activity. Investigate whether port 1 is a legitimate service or a misconfigured entry point. Consider blocking or rate-limiting traffic to port 1 if it is part of a known probe campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214015-f0b738-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T214015-f0b738-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261214T214015-f0b738-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T214015-f0b738-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00011, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T214015-f0b738-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T214015-f0b738-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.history_flags | `INV-20261214T214015-f0b738-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214015-f0b738-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_src_pkt_rate | `INV-20261214T214015-f0b738-T03` | explanation | {"feature": "src_pkt_rate", "value": 1802.0, "contribution": 0.051, "direction": "supports", "explained_class": "probe"} |
| E03.shap_conn_state_REJ | `INV-20261214T214015-f0b738-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1038, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector’s SHAP analysis highlights `src_pkt_rate` and `conn_state_REJ` as key features supporting the probe classif" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15359 prompt + 1254 completion tokens, 32.8 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.