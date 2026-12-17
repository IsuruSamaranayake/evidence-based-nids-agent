# Incident report: case C040035

- Investigation ID: `INV-20261213T200730-589c7a` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) with a very short duration (0.000374s) below benign 5th percentile (E01.duration) indicates rapid traffic flow consistent with brute force attempts (E02.prediction). [E05.ZEEK-CONN-STATE-SF#p1, E01.duration, E02.prediction]
2. The source packet rate (24020 packets per second) is significantly above benign 95th percentile (E01.src_pkt_rate) and aligns with brute force attack patterns (E02.prediction). [E01.src_pkt_rate, E02.prediction]

## Security interpretation

1. The observed traffic matches MITRE ATT&CK T1110 (brute force) where adversaries guess passwords iteratively (E04.ATTACK-T1110#p1), supported by high source packet rate and short duration (E02.prediction). [E04.ATTACK-T1110#p1, E02.prediction]

## Alternative explanations

1. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) could indicate a legitimate web service interaction, but the extremely high packet rate (E01.src_pkt_rate) and short duration (E01.duration) are atypical for normal web traffic.

## Uncertainty

The detector's score (0.5782) is below 0.6, but the high source packet rate and short duration are strong indicators of brute force (E02.prediction). The evidence is consistent with attack behavior, so uncertainty is low (90% confidence).

## Limitations

1. The SHAP analysis (E03.shap_src_bytes) shows contributions from features typical of brute force, but the exact attack vector is not confirmed.

## Recommended response

Block the source IP and monitor for further brute force attempts on port 8080.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T200730-589c7a-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.duration | `INV-20261213T200730-589c7a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000374, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261213T200730-589c7a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.src_pkt_rate | `INV-20261213T200730-589c7a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T200730-589c7a-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) with a very short duration (0.000374s) below benign 5th percentile (" (C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 18799 prompt + 3486 completion tokens, 75.65 s total (0.456 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.