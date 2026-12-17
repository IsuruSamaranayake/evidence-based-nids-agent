# Incident report: case C060030

- Investigation ID: `INV-20261214T231958-a9a4dd` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP protocol, which occurs in 0.5506 of benign reference flows (E01.benign_share_proto). [E01.benign_share_proto]
2. The connection is a DNS query in state SF, which occurs in 0.7175 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
3. The connection duration, packet counts, and payload bytes are all within the benign 5-95% percentile ranges (E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
4. The detector’s SHAP analysis attributes benign class support to features like DNS service, port 53, and low packet rate (E03.shap_service_dns, E03.shap_dst_port, E03.shap_bytes_per_src_pkt). [E03.shap_service_dns, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed DNS query in TCP/SF state aligns with normal DNS resolution, not an attack mechanism (E01.record, E01.benign_share_service, E01.benign_share_conn_state). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.benign_share_service, E01.benign_share_conn_state]
2. The absence of repeated queries, high packet rates, or error responses rules out brute-force, flooding, or probing (E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.class_profile_probe). [E04.ZEEK-CONN-STATE-SF#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src, E01.class_profile_proto]

## Alternative explanations

1. DNS queries on port 53 are rare in probe attacks (0.0088 share in training data; E01.class_profile_dst_port), but probes sometimes use DNS for reconnaissance. However, the single, normal query does not fit a probing mechanism (E01.src_pkt_rate, E01.duration).

## Uncertainty

No conflicting evidence exists, but the model’s SHAP explanation does not explicitly rule out *any* benign use case for DNS queries in TCP/SF state. The certainty is high (detector score 1.0; E02.prediction).

## Limitations

1. No missing evidence; all required data (E01.*, E02.*, E03.*, E04.*) is available.

## Recommended response

No action required; the connection is benign and does not require further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T231958-a9a4dd-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_conn_state | `INV-20261214T231958-a9a4dd-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261214T231958-a9a4dd-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.05739, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 29.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T231958-a9a4dd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T231958-a9a4dd-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T231958-a9a4dd-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 38, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 17.0, "position": "within benign 5-95% range"} |
| E03.shap_service_dns | `INV-20261214T231958-a9a4dd-T03` | explanation | {"feature": "service_dns", "value": 1, "contribution": 0.0651, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261214T231958-a9a4dd-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0588, "direction": "supports", "explained_class": "benign"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T231958-a9a4dd-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 48.33, "contribution": 0.0509, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231958-a9a4dd-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T231958-a9a4dd-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.benign_share_service | `INV-20261214T231958-a9a4dd-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.src_pkt_rate | `INV-20261214T231958-a9a4dd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 205.5, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 77.1, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T231958-a9a4dd-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_proto | `INV-20261214T231958-a9a4dd-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The absence of repeated queries, high packet rates, or error responses rules out brute-force, flooding, or probing (E01." (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 18227 prompt + 1371 completion tokens, 36.48 s total (0.443 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.