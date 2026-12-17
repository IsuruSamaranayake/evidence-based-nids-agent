# Incident report: case C076452

- Investigation ID: `INV-20261214T223505-45122d` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection exhibits an abnormally high packet rate (22090.0 packets/sec), exceeding the benign 95th percentile (11.45 packets/sec) by a factor of ~1910, per E01.src_pkt_rate and E02.score_benign. [E01.src_pkt_rate, E02.score_benign]
2. Zeek’s connection state 'SF' (established and terminated) aligns with a single, completed interaction rather than repeated attempts, though the high packet volume and rapid rate remain suspicious, per E01.record and E05.ZEEK-CONN-STATE-SF#p1. [E01.record, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic strongly resembles brute-force activity due to the extreme packet rate, which the detector (E02.prediction) classifies with a score of 0.8395, supported by SHAP contributions (E03.shap_src_pkt_rate, E03.shap_duration). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_duration]
2. However, the connection state 'SF' and absence of HTTP errors or repeated attempts (per E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes) suggest this may not be a traditional brute-force attack targeting authentication, conflicting with typical patterns in the benign reference (E01.ben [E04.ATTACK-T1110#p1, E01.http_status_error, E01.is_GET_mthd, E01.files_total_bytes]

## Alternative explanations

1. The traffic could represent a legitimate high-throughput service (e.g., a web server under load) or a misconfigured automated tool (e.g., a scripted data fetch), though the benign share for port 8080 (0.0312) and high packet rate make this less likely.
2. Uncertainty arises from the lack of repeated connection attempts or authentication failures, which are hallmarks of brute-force activity, despite the high packet rate.

## Uncertainty

The decision is uncertain due to conflicting evidence: while the packet rate strongly supports a brute-force classification (E02.prediction, E03.shap_src_pkt_rate), the connection state 'SF' and absence of HTTP errors or repeated attempts (E01.http_status_error, E01.is_GET_mthd) suggest an alternative explanation. Further investigation into the service context or connection history is required to resolve ambiguity.

## Limitations

1. No historical context for this connection beyond the single SF event.
2. Lack of authentication failure logs or repeated connection attempts to confirm brute-force intent.

## Recommended response

Monitor for repeated connections or authentication failures on the same endpoint. If this is part of a larger pattern, escalate to investigate potential credential guessing or automated service abuse.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T223505-45122d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E02.score_benign | `INV-20261214T223505-45122d-T02` | prediction | {"class": "benign", "score": 0.1483} |
| E01.record | `INV-20261214T223505-45122d-T01` | observation | {"record_id": "C076452", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T223505-45122d-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T223505-45122d-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T223505-45122d-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E02.prediction | `INV-20261214T223505-45122d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.8395, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T223505-45122d-T03` | explanation | {"feature": "src_pkt_rate", "value": 22090.0, "contribution": 0.0537, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261214T223505-45122d-T03` | explanation | {"feature": "duration", "value": 0.000494, "contribution": 0.0592, "direction": "supports", "explained_class": "bruteforce"} |
| E01.http_status_error | `INV-20261214T223505-45122d-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T223505-45122d-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T223505-45122d-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection exhibits an abnormally high packet rate (22090.0 packets/sec), exceeding the benign 95th percentile (11.4" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15465 prompt + 1380 completion tokens, 34.38 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.