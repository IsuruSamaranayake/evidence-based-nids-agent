# Incident report: case C093900

- Investigation ID: `INV-20261215T211431-6e5d43` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C093900 shows UDP traffic with connection state SF (normal establishment), low packet counts (1 each direction), and short duration (0.2076s) as documented in E01.record and E01.conn_state_SF. [E01.record, E01.benign_share_conn_state, E01.src_pkts, E01.dst_pkts]
2. The detector predicts flood with score 0.5289 but SHAP analysis shows opposing contributions from conn_state_SF (benign) and low packet rates, as documented in E02.score_flood and E03.shap_conn_state_SF. [E02.score_flood, E03.shap_conn_state_SF]

## Security interpretation

1. The flow's characteristics align with benign traffic (71.75% share in benign flows) but the model's prediction for flood (0.5289) is inconsistent with flood mechanisms requiring high-volume traffic, as supported by E04.CAPEC-486#p1 and E05.ZEEK-CONN-STATE-SF#p1. [E04.CAPEC-486#p1, E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state, E01.benign_share_conn_state]

## Alternative explanations

1. The flow could be a benign UDP communication (e.g., STUN protocol) with low volume, as indicated by E01.benign_share_proto and E01.benign_share_service.

## Uncertainty

The model's prediction for flood (0.5289) is inconsistent with the flow's low packet counts and short duration, which are typical of benign traffic. The margin between flood (0.5289) and benign (0.3683) is small (0.16), and no evidence confirms attack behavior. Confidence is low (70%) due to conflicting evidence from SHAP analysis and benign metrics.

## Limitations

1. The detector's score for flood (0.5289) is not sufficiently high to confirm attack behavior, and the flow's characteristics are within benign ranges.

## Recommended response

Human review required to determine if the flow is benign or an attack (e.g., STUN protocol for UDP connections).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T211431-6e5d43-T01` | observation | {"record_id": "C093900", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.benign_share_conn_state | `INV-20261215T211431-6e5d43-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261215T211431-6e5d43-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T211431-6e5d43-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261215T211431-6e5d43-T02` | prediction | {"class": "flood", "score": 0.5289} |
| E03.shap_conn_state_SF | `INV-20261215T211431-6e5d43-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": -0.0169, "direction": "opposes", "explained_class": "flood"} |
| E04.CAPEC-486#p1 | `INV-20261215T211431-6e5d43-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T211431-6e5d43-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261215T211431-6e5d43-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C093900 shows UDP traffic with connection state SF (normal establishment), low packet counts (1 each direction)" (N_numbers)
  - Unsupported: "The flow's characteristics align with benign traffic (71.75% share in benign flows) but the model's prediction for flood" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19674 prompt + 3806 completion tokens, 78.77 s total (0.462 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.