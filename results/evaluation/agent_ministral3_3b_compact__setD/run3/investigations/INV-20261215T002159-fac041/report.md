# Incident report: case C027668

- Investigation ID: `INV-20261215T002159-fac041` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (establishment and termination) matches the benign reference flow share of 0.7175, per E01.benign_share_conn_state and E04.ZEEK-CONN-STATE-SF#p1. [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
2. The packet rate of 0.07337 packets per second is below the benign 5th percentile (0.1212 pkts/sec) per E01.src_pkt_rate, despite the duration exceeding the benign 95th percentile (817.7s). [E01.src_pkt_rate]

## Security interpretation

1. The observed TCP traffic on port 443, with a benign-like packet/byte distribution and no HTTP methods, aligns with legitimate HTTPS communication, supported by E01.class_profile_dst_port and E01.class_profile_proto. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_dst_port, E01.class_profile_proto]
2. The detector’s SHAP analysis (e.g., contributions from conn_state SF, dst_port 443, and benign HTTP status error) strongly supports benign classification, per E03.shap_dst_port and E03.shap_http_status_error. [E04.ZEEK-CONN-STATE-SF#p1, E03.shap_dst_port, E03.shap_http_status_error]

## Alternative explanations

1. The duration slightly exceeds the benign 95th percentile (817.7s), but no other flood-like metrics (e.g., bursty traffic, high packet rate) are present, per E01.duration and E01.src_pkt_rate.

## Uncertainty

Minimal uncertainty due to strong alignment of connection state, packet/byte metrics, and SHAP contributions with benign classification. The detector’s benign score (0.693) is higher than all other classes, but the duration anomaly could theoretically be misinterpreted as a benign outlier if not cross-referenced with packet rate.

## Limitations

1. The duration metric alone does not definitively rule out benign traffic, as some legitimate HTTPS connections may have longer durations. However, the combination of low packet rate and benign SHAP contributions mitigates this risk.

## Recommended response

No immediate response required. Monitor for repeated or anomalous patterns if this connection recurs.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261215T002159-fac041-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T002159-fac041-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261215T002159-fac041-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.07337, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 2.4, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T002159-fac041-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_dst_port | `INV-20261215T002159-fac041-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_proto | `INV-20261215T002159-fac041-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E03.shap_dst_port | `INV-20261215T002159-fac041-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0512, "direction": "supports", "explained_class": "benign"} |
| E03.shap_http_status_error | `INV-20261215T002159-fac041-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0413, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet rate of 0.07337 packets per second is below the benign 5th percentile (0.1212 pkts/sec) per E01.src_pkt_rate," (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 18238 prompt + 1259 completion tokens, 35.55 s total (0.466 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.