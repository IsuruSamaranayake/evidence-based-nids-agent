# Incident report: case C124357

- Investigation ID: `INV-20261215T194851-858e58` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The detector predicts bruteforce with 99.19% confidence (E02.prediction), but the flow shows a single SSL connection with no HTTP errors (E01.http_status_error) and within benign traffic metrics (E01.duration, E01.src_pkts, E01.dst_pkts). [E02.prediction, E01.http_status_error, E01.duration, E01.src_pkts]
2. The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) indicates a normal SSL connection, which is inconsistent with brute force attack patterns that typically involve multiple failed login attempts (E04.ATTACK-T1110#p1). [E05.ZEEK-CONN-STATE-SF#p1, E04.ATTACK-T1110#p1]

## Security interpretation

1. The flow's characteristics align with normal SSL usage (E01.service, E01.conn_state) rather than brute force attacks (E04.ATTACK-T1110#p1), as brute force requires multiple failed attempts but this flow shows a single connection with no HTTP errors (E01.http_status_error). [E04.ATTACK-T1110#p1, E01.http_status_error, E01.src_pkts]

## Alternative explanations

1. The detector's high confidence (E02.prediction) may stem from model training on SSL flows that are part of brute force attacks, but the actual traffic shows no signs of failed logins (E01.http_status_error=0).

## Uncertainty

The flow's single SSL connection with no HTTP errors (E01.http_status_error) contradicts brute force attack patterns (E04.ATTACK-T1110#p1), but the detector's model may have misclassified legitimate traffic. Confidence in benign classification is high based on traffic metrics (E01.duration, E01.src_pkts) and connection state (E05.ZEEK-CONN-STATE-SF#p1).

## Limitations

1. The SHAP explanation (E03.shap_duration) shows features supporting bruteforce, but these are model-specific attributions, not real-world attack indicators (E03.explanation).

## Recommended response

Monitor for multiple failed login attempts on port 443 (E01.dst_port) to confirm if this is a legitimate SSL connection or an ongoing brute force attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261215T194851-858e58-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9919, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_status_error | `INV-20261215T194851-858e58-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261215T194851-858e58-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 17.04, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T194851-858e58-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 26, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 82.0, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T194851-858e58-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261215T194851-858e58-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19894 prompt + 4097 completion tokens, 80.52 s total (0.44 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.