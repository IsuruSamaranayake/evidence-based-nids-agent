# Incident report: case C175975

- Investigation ID: `INV-20261215T232443-e2e5e9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The flow C175975 shows UDP protocol with destination port 80 and connection state S0, matching MITRE ATT&CK T1498.001's description of direct network floods. [E01.record, E03.ATTACK-T1498.001#p1]
2. The flow has zero responder packets (dst_pkts = 0) and no HTTP transaction depth, which is typical for UDP floods but could also indicate misconfiguration. [E01.dst_pkts, E01.http_trans_depth]

## Security interpretation

1. The detector predicts flood with high confidence (0.9988), but the absence of explain_prediction evidence prevents definitive classification. [E03.ATTACK-T1498.001#p1, E02.prediction]

## Alternative explanations

1. The flow could be a legitimate UDP service misconfiguration (e.g., DNS over UDP on port 80) or a benign traffic pattern with no responder packets.

## Uncertainty

The detector's prediction lacks explanation for why it classified this as flood, so the behavior cannot be confirmed as an attack. Confidence: 70%.

## Limitations

1. Required evidence 'explain_prediction' is unavailable, per the EVIDENCE INDEX.

## Recommended response

Re-run the detector with explain_prediction enabled to validate the classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261215T232443-e2e5e9-T01` | observation | {"record_id": "C175975", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E03.ATTACK-T1498.001#p1 | `INV-20261215T232443-e2e5e9-T03` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261215T232443-e2e5e9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261215T232443-e2e5e9-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261215T232443-e2e5e9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9988, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 3 tool calls, 37871 prompt + 6200 completion tokens, 131.53 s total (0.028 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.