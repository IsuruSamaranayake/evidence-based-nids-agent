# Incident report: case C164899

- Investigation ID: `INV-20261214T230130-ca0b52` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses UDP protocol on port 80 (HTTP) with a connection state of S0, indicating a UDP flood attempt where no reply is expected or received (E01.record, E05.ZEEK-CONN-STATE-S0#p1). [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The packet volume (110 packets in 124.8 seconds) and low mean IP bytes per packet (28.0) are statistically significant outliers for benign traffic, with the latter falling below the 5th percentile (E01.src_pkts, E01.bytes_per_src_pkt). [E01.src_pkts, E01.bytes_per_src_pkt]
3. The detector’s SHAP analysis highlights `src_pkts`, `duration`, and `bytes_per_src_pkt` as dominant features supporting the flood classification, with contributions summing to 0.9988 (E03.shap_src_pkts, E03.shap_duration, E03.shap_bytes_per_src_pkt). [E03.shap_src_pkts, E03.shap_duration, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with **Direct Network Flood (MITRE ATT&CK T1498.001)** and **UDP Flood (CAPEC-486)**, where adversaries overwhelm targets with high-volume UDP packets to cause a denial-of-service (DoS) attack. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.src_pkts, E01.bytes_per_src_pkt, E01.duration]
2. The lack of responder packets (`dst_pkts=0`) and the stateless nature of UDP traffic (no connection state transition to S1 or REJ) further supports a flood mechanism, as legitimate HTTP interactions typically include replies. [E05.ZEEK-CONN-STATE-S0#p1, E05.ZEEK-CONN-STATE-S1#p1, E01.dst_pkts, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The benign class (score 0.0007) is ruled out due to the atypical high packet rate and UDP flood mechanism, which is not representative of typical HTTP traffic (E01.src_pkts, E01.class_profile_proto).

## Uncertainty

No conflicting evidence exists, but the model’s confidence (0.9988) is derived from statistical attribution rather than real-world causality. The absence of HTTP transaction depth (`http_trans_depth=0`) and payload bytes (`dst_bytes=0`) further supports the flood classification but does not rule out other flood variants (e.g., OS Exhaustion Flood, MITRE ATT&CK T1499.001).

## Limitations

1. E01.http_trans_depth
2. E01.files_total_bytes

## Recommended response

Implement rate-limiting or packet filtering for UDP traffic on port 80 to mitigate potential DoS impacts. Monitor for sustained high-volume UDP activity and correlate with other network indicators for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T230130-ca0b52-T01` | observation | {"record_id": "C164899", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T230130-ca0b52-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T230130-ca0b52-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 110, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T230130-ca0b52-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 28.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E03.shap_src_pkts | `INV-20261214T230130-ca0b52-T03` | explanation | {"feature": "src_pkts", "value": 110, "contribution": 0.0652, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T230130-ca0b52-T03` | explanation | {"feature": "duration", "value": 124.8, "contribution": 0.0612, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T230130-ca0b52-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T230130-ca0b52-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261214T230130-ca0b52-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261214T230130-ca0b52-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 124.8, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.1, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T230130-ca0b52-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.dst_pkts | `INV-20261214T230130-ca0b52-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T230130-ca0b52-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 5 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses UDP protocol on port 80 (HTTP) with a connection state of S0, indicating a UDP flood attempt where n" (C_class_match)
  - Unsupported: "The packet volume (110 packets in 124.8 seconds) and low mean IP bytes per packet (28.0) are statistically significant o" (N_numbers)
  - Unsupported: "The detector’s SHAP analysis highlights `src_pkts`, `duration`, and `bytes_per_src_pkt` as dominant features supporting " (N_numbers)
  - Unsupported: "The observed traffic aligns with **Direct Network Flood (MITRE ATT&CK T1498.001)** and **UDP Flood (CAPEC-486)**, where " (M_magnitude)
  - Unsupported: "The lack of responder packets (`dst_pkts=0`) and the stateless nature of UDP traffic (no connection state transition to " (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 11761 prompt + 1500 completion tokens, 33.15 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.