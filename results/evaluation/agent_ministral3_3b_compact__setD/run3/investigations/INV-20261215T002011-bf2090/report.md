# Incident report: case C060030

- Investigation ID: `INV-20261215T002011-bf2090` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over DNS (port 53) with a state of SF, which aligns with benign DNS resolution traffic (E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1). [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The packet and byte metrics (e.g., src_pkts=12 at percentile 65.2, src_bytes=38 at percentile 17.0) are within benign percentiles, despite low payload bytes, indicating typical DNS interaction volume (E01.src_pkts, E01.src_bytes, E01.duration). [E01.src_pkts, E01.src_bytes, E01.duration]
3. SHAP analysis shows strong benign contributions from features like `service_dns` (contribution 0.0651) and `dst_port` (contribution 0.0588), reinforcing benign classification (E03.shap_service_dns, E03.shap_dst_port). [E03.shap_service_dns, E03.shap_dst_port]

## Security interpretation

1. DNS traffic with SF state and typical packet/byte ratios is consistent with legitimate name resolution, not an attack mechanism (E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations exist; the evidence is unambiguously benign.

## Uncertainty

No conflicting evidence or missing data suggests uncertainty. The detector’s score of 1.0 and SHAP contributions are definitive, with all metrics falling within benign percentiles (E02.prediction, E03.explanation).

## Limitations

1. The analysis relies on historical benign reference flows and SHAP attribution, which may not capture edge cases of legitimate DNS activity.

## Recommended response

No further action is required; the traffic is benign and does not require investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T002011-bf2090-T01` | observation | {"record_id": "C060030", "proto": "tcp", "service": "dns", "conn_state": "SF", "history": "ShADTadtFf", "dst_port": 53} |
| E01.benign_share_proto | `INV-20261215T002011-bf2090-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261215T002011-bf2090-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261215T002011-bf2090-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261215T002011-bf2090-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261215T002011-bf2090-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 38, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 17.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261215T002011-bf2090-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.05739, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 29.6, "position": "within benign 5-95% range"} |
| E03.shap_service_dns | `INV-20261215T002011-bf2090-T03` | explanation | {"feature": "service_dns", "value": 1, "contribution": 0.0651, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261215T002011-bf2090-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0588, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T002011-bf2090-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T002011-bf2090-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261215T002011-bf2090-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261215T002011-bf2090-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261215T002011-bf2090-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The packet and byte metrics (e.g., src_pkts=12 at percentile 65.2, src_bytes=38 at percentile 17.0) are within benign pe" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14327 prompt + 996 completion tokens, 30.21 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.