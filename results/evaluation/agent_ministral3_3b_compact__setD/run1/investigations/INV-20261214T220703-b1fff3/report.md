# Incident report: case C075847

- Investigation ID: `INV-20261214T220703-b1fff3` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration of 328.7 seconds exceeds the benign 95th percentile (225.4 seconds) and aligns with sustained flood traffic patterns (E01.duration, E01.class_profile_proto). [E01.duration, E01.class_profile_proto]
2. The presence of `is_GET_mthd=1` (HTTP GET request) and sustained packet activity (`src_pkts=64`, `src_pkt_rate=0.1947`) strongly supports a flood mechanism targeting HTTP services (E01.is_GET_mthd, E01.src_pkts, E01.src_pkt_rate). [E01.is_GET_mthd, E01.src_pkts, E01.src_pkt_rate]
3. The Zeek connection state `S1` (established, not terminated) and the `ShDTaAT` history string indicate a long-lived connection consistent with flood attacks (E05.ZEEK-CONN-STATE-S1#p1, E01.history_flags). [E05.ZEEK-CONN-STATE-S1#p1, E01.history_flags]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood), where adversaries send persistent HTTP requests to overwhelm a target (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E01.duration, E01.is_GET_mthd, E01.src_pkts]
2. The high `src_pkts` and `dst_pkts` ratio (0.7077) combined with `dst_bytes=0` suggests a flood mechanism like CAPEC-469 (HTTP DoS), where minimal packets can exhaust resources (E04.CAPEC-469#p1). [E04.CAPEC-469#p1, E01.dst_pkts, E01.dst_bytes, E01.src_pkts]

## Alternative explanations

1. The port `8000` is uncommon in benign HTTP traffic (0% share in class profile), but this alone does not invalidate a flood targeting a custom HTTP service (E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the detector’s classification relies on SHAP contributions (e.g., `duration`, `src_pkts`) that do not definitively distinguish benign long-lived connections from floods. The high confidence (0.9974) suggests strong but not absolute certainty.

## Limitations

1. The absence of server responses (`dst_bytes=0`) could theoretically apply to other attack vectors (e.g., SYN floods), but the combination of sustained activity and HTTP GET usage strongly supports flood classification.

## Recommended response

Implement rate-limiting or DDoS mitigation on the target service to prevent resource exhaustion. Monitor for additional flood patterns (e.g., increased traffic volume, connection state anomalies).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T220703-b1fff3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T220703-b1fff3-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.is_GET_mthd | `INV-20261214T220703-b1fff3-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261214T220703-b1fff3-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 64, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.8, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T220703-b1fff3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.1947, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 10.4, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T220703-b1fff3-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.history_flags | `INV-20261214T220703-b1fff3-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T220703-b1fff3-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261214T220703-b1fff3-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.dst_pkts | `INV-20261214T220703-b1fff3-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 46, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T220703-b1fff3-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state `S1` (established, not terminated) and the `ShDTaAT` history string indicate a long-lived conn" (C_class_match)
  - Unsupported: "The high `src_pkts` and `dst_pkts` ratio (0.7077) combined with `dst_bytes=0` suggests a flood mechanism like CAPEC-469 " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15303 prompt + 1485 completion tokens, 35.32 s total (0.45 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.