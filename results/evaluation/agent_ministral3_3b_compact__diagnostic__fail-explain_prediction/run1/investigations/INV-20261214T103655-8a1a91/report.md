# Incident report: case C032996

- Investigation ID: `INV-20261214T103655-8a1a91` (diagnostic run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over SSL (service="ssl") with port 443, which occurs in 0.2227 of benign reference flows (E01.benign_share_service). [E01.benign_share_service]
2. The connection is in the SF (active open) state, consistent with normal TLS handshake behavior (E04.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
3. The Zeek history string `ShADTadttTFf` indicates multiple packet exchanges typical of TLS negotiation, with a duration of 169.0 seconds within benign percentiles (E01.duration, E01.hist_len). [E01.duration, E01.hist_len]

## Security interpretation

1. The observed TLS traffic behavior aligns with benign client-server communication, but the absence of the `explain_prediction` tool prevents a definitive probabilistic explanation of the model’s confidence (E02.prediction). [E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E01.class_profile_proto]

## Alternative explanations

1. The high benign probability (0.9779) from the Random Forest model (E02.prediction) suggests benign behavior, but the lack of `explain_prediction` prevents ruling out edge cases where benign flows might be misclassified.
2. The benign class profile for SSL traffic (E01.class_profile_service) and port 443 (E01.class_profile_dst_port) supports this assessment, but insufficient evidence prevents full certainty.

## Uncertainty

The assessment is uncertain due to the **unavailable required evidence** (`explain_prediction`), which would clarify whether the benign prediction is robust or influenced by model ambiguity. Conflicting evidence is absent, but the absence of probabilistic justification reduces confidence in the decision.

## Limitations

1. The decision relies on the detector’s high benign confidence (0.9779) without detailed model reasoning (E02.prediction UNAVAILABLE REQUIRED EVIDENCE).
2. No probabilistic breakdown of the model’s leaf probabilities or feature contributions is available (E02.explain_prediction UNAVAILABLE REQUIRED EVIDENCE).

## Recommended response

Monitor the connection for anomalous behavior or request additional probabilistic justification from the detector to confirm benign classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_service | `INV-20261214T103655-8a1a91-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T103655-8a1a91-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T103655-8a1a91-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261214T103655-8a1a91-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 169.0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.9, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T103655-8a1a91-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 12, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 95.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T103655-8a1a91-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9779, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261214T103655-8a1a91-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over SSL (service="ssl") with port 443, which occurs in 0.2227 of benign reference flows (E01.be" (N_numbers)

## Resource use

8 LLM calls, 6 tool calls, 24662 prompt + 2007 completion tokens, 45.07 s total (0.037 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.