# Incident report: case C156739

- Investigation ID: `INV-20261214T213501-cd2f9b` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.000292 seconds) and packet rate (25540 packets per second) are below and above the benign 5-95% percentile ranges, respectively, but these metrics alone do not definitively distinguish between benign and malicious traffic (E01.duration, E01.src_pkt_rate). [E01.duration, E01.src_pkt_rate]
2. The connection state 'SF' (established but not terminated) aligns with benign TCP traffic, as it occurs in 71.75% of benign reference flows, but the high packet rate contradicts typical benign activity (E01.benign_share_conn_state, E01.src_pkt_rate). [E01.benign_share_conn_state, E01.src_pkt_rate]

## Security interpretation

1. The high packet rate (25540 pps) could theoretically indicate brute-force probing, as it exceeds the benign 95th percentile, but the absence of HTTP errors or file transfers weakens this attribution (E01.src_pkt_rate, E01.http_status_error). [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.http_status_error]

## Alternative explanations

1. The connection state 'SF' and low payload bytes (290 src_bytes, 127 dst_bytes) suggest a brief, possibly legitimate interaction, but the extreme packet rate remains unexplained (E01.src_bytes, E01.dst_bytes, E01.src_pkt_rate).

## Uncertainty

Conflicting evidence from both benign and bruteforce SHAP contributions (0.2781 vs. 0.5412) and overlapping feature contributions (e.g., `hist_resp_d`, `src_bytes`) leaves no definitive mechanism to classify this flow. The detector’s model lacks clarity on why such a short-lived, high-rate connection would be benign or malicious. A human review is required to resolve ambiguity.

## Limitations

1. The model’s SHAP values do not provide actionable insights into the real-world cause of the traffic (e.g., repeated authentication attempts or legitimate API calls). The connection state 'SF' alone is insufficient to rule out brute-force probing without additional context (E05.ZEEK-CONN-STATE-SF#p1,

## Recommended response

Further investigation is needed to determine if this flow represents a legitimate system interaction or an anomalous brute-force attempt. Consider monitoring for repeated connections from the same source IP or additional context (e.g., application-layer behavior) to validate the classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T213501-cd2f9b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000292, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.6, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T213501-cd2f9b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 25540.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E01.benign_share_conn_state | `INV-20261214T213501-cd2f9b-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ATTACK-T1110#p1 | `INV-20261214T213501-cd2f9b-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.http_status_error | `INV-20261214T213501-cd2f9b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate (25540 pps) could theoretically indicate brute-force probing, as it exceeds the benign 95th percent" (M_magnitude)

## Resource use

6 LLM calls, 6 tool calls, 20311 prompt + 1406 completion tokens, 38.38 s total (0.895 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.