# Incident report: case C148689

- Investigation ID: `INV-20261214T224141-544c8d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1672 packets per second exceeds the benign 95th percentile (1182.0 packets/sec) by a significant margin (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection duration (0.000196 seconds) is below the benign 5th percentile (0.000422 seconds), indicating an abnormally brief interaction (E01.duration). [E01.duration]

## Security interpretation

1. The traffic pattern aligns with port scanning techniques (CAPEC-300, CAPEC-308), where rapid, rejected connection attempts are used to probe open ports (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.duration, E01.benign_share_conn_state]
2. The detector’s high confidence (0.9933) in the `probe` class is supported by SHAP analysis, where `conn_state=REJ` and `src_pkt_rate` are key contributing features (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S0#p1, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. The port (1804) is uncommon in benign flows, but no benign service is known to use it (E01.class_profile_dst_port). However, this does not negate the probe behavior, as scanning often targets arbitrary ports.
2. The detector’s classification is robust, with negligible overlap to other attack classes (e.g., flood score = 0.0062, E02.score_flood).

## Uncertainty

No conflicting evidence exists, but the port (1804) is atypical for benign traffic. The detector’s confidence (0.9933) is extremely high, but the real-world cause of the traffic remains unobserved (e.g., no payload inspection for probe-specific artifacts).

## Limitations

1. No HTTP/TCP payload data available to confirm probe intent (e.g., SYN packets, E01.http_trans_depth = 0).

## Recommended response

Investigate further with deeper packet inspection (e.g., SYN/ACK patterns, probe payloads) or correlate with other network segments to confirm port-scanning activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224141-544c8d-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224141-544c8d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1672.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T224141-544c8d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000196, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224141-544c8d-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T224141-544c8d-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224141-544c8d-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T224141-544c8d-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_conn_state_REJ | `INV-20261214T224141-544c8d-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1025, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T224141-544c8d-T03` | explanation | {"feature": "src_pkt_rate", "value": 1672.0, "contribution": 0.0553, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (0.000196 seconds) is below the benign 5th percentile (0.000422 seconds), indicating an abnormal" (M_magnitude)
  - Unsupported: "The detector’s high confidence (0.9933) in the `probe` class is supported by SHAP analysis, where `conn_state=REJ` and `" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14806 prompt + 1218 completion tokens, 32.5 s total (0.43 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.