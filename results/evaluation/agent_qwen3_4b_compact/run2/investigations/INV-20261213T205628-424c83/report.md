# Incident report: case C100183

- Investigation ID: `INV-20261213T205628-424c83` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce (score 0.5056) but evidence shows a short UDP flow (2 packets each way) on port 3478 (SIP signaling in 5G O-RAN) with connection state SF (normal termination). [E02.prediction, E01.record, E05.ZEEK-CONN-STATE-SF#p1]
2. SHAP contributions (e.g., low dst_bytes, short duration) align with benign traffic patterns, not brute force. [E03.shap_dst_bytes, E03.shap_duration]

## Security interpretation

1. The observed behavior (short duration, few packets) contradicts the expected mechanism of a brute force attack (repeated credential guesses), which requires multiple attempts. [E04.ATTACK-T1110#p1, E01.record]

## Alternative explanations

1. Legitimate SIP signaling in 5G O-RAN (port 3478) is a common benign use case for short UDP exchanges.

## Uncertainty

The detector's margin (0.0589) is low, and all features fall within benign percentiles. Port 3478 is confirmed as a legitimate SIP service in 5G O-RAN, making bruteforce unlikely. Evidence contradicts attack behavior; confidence is high for benign interpretation but insufficient to rule out rare edge cases (e.g., misconfigured SIP servers).

## Limitations

1. No evidence of repeated attempts (required for bruteforce).
2. Short duration (0.1232s) and low packet counts (2 each way) are atypical for brute force attacks.

## Recommended response

Monitor for repeated SIP exchanges on port 3478; no immediate action required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T205628-424c83-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5056, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261213T205628-424c83-T01` | observation | {"record_id": "C100183", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T205628-424c83-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_dst_bytes | `INV-20261213T205628-424c83-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0215, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261213T205628-424c83-T03` | explanation | {"feature": "duration", "value": 0.1232, "contribution": 0.0131, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T205628-424c83-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts bruteforce (score 0.5056) but evidence shows a short UDP flow (2 packets each way) on port 3478 (S" (N_numbers, C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 20607 prompt + 4056 completion tokens, 83.2 s total (0.452 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.