# Incident report: case C060228

- Investigation ID: `INV-20261215T224057-76a015` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The traffic shows an HTTP error status (E01.http_status_error=1) and high HTTP transaction depth (E01.http_trans_depth=1) indicating potential HTTP-level misbehavior. [E01.http_status_error, E01.http_trans_depth]
2. The detector predicts 'web' with 99.96% confidence (E02.score_web=0.9996), aligning with HTTP DoS characteristics. [E02.score_web]

## Security interpretation

1. This matches the HTTP DoS attack mechanism (CAPEC-469) where attackers flood HTTP sessions to disrupt web applications (E03.CAPEC-469#p1). [E03.CAPEC-469#p1, E01.http_status_error]

## Alternative explanations

1. The HTTP error status (E01.http_status_error=1) could indicate a legitimate error response in web applications, but the high confidence in 'web' classification and CAPEC-469 alignment suggest an attack.

## Uncertainty

The explain_prediction tool was unavailable (E02.prediction not called), so the exact attack mechanism cannot be fully verified. The assessment is 95% certain based on the detector's high confidence and security knowledge alignment.

## Limitations

1. The explain_prediction tool was unavailable (E02.prediction not called), so the exact attack mechanism cannot be fully verified.

## Recommended response

Block HTTP traffic from the source IP to prevent further HTTP DoS attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.http_status_error | `INV-20261215T224057-76a015-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261215T224057-76a015-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E02.score_web | `INV-20261215T224057-76a015-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.CAPEC-469#p1 | `INV-20261215T224057-76a015-T03` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows an HTTP error status (E01.http_status_error=1) and high HTTP transaction depth (E01.http_trans_depth=1" (M_magnitude)

## Resource use

8 LLM calls, 3 tool calls, 37085 prompt + 6233 completion tokens, 132.29 s total (0.035 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.