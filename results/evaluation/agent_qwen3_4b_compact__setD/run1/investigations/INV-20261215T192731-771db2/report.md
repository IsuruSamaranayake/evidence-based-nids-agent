# Incident report: case C020581

- Investigation ID: `INV-20261215T192731-771db2` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with a score of 0.6287 (E02.prediction). [E02.prediction]
2. The connection state is SF (E01.conn_state), which is a normal establishment and termination (E05.ZEEK-CONN-STATE-SF#p1). [E01.record, E05.ZEEK-CONN-STATE-SF#p1]
3. The source packet rate is 22270 packets per second, significantly above the benign median of 11.45 (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. The high source packet rate aligns with MITRE ATT&CK T1110 (brute force) where attackers send repeated requests to guess credentials (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate]

## Alternative explanations

1. The connection state SF is normal for legitimate flows (E05.ZEEK-CONN-STATE-SF#p1), but the high packet rate suggests rapid credential guessing.

## Uncertainty

The service is '-' (E01.service), which is common in benign flows (30.83%) but may indicate a non-standard service; however, the high packet rate strongly supports bruteforce (E01.src_pkt_rate).

## Limitations

1. The dst_port=8080 is common in web services (E01.class_profile_dst_port), but the attack context requires further verification of the service type.

## Recommended response

Block port 8080 for brute force attempts and implement rate limiting on the source IP.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261215T192731-771db2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6287, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261215T192731-771db2-T01` | observation | {"record_id": "C020581", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T192731-771db2-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261215T192731-771db2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1110#p1 | `INV-20261215T192731-771db2-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 21023 prompt + 4388 completion tokens, 81.17 s total (0.678 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.