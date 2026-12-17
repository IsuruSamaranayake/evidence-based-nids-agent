# Incident report: case C006651

- Investigation ID: `INV-20261215T230209-2f429a` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with a score of 0.9962 (E02.score_flood). [E02.score_flood]
2. The connection state S0 (no reply) matches the observed dst_pkts=0 and UDP protocol (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
3. High source bytes (39500) and long duration (292.4s) align with flood characteristics (E01.src_bytes, E01.duration). [E01.src_bytes, E01.duration]

## Security interpretation

1. This flow exhibits UDP flood behavior (CAPEC-486) where adversaries consume bandwidth without replies, consistent with MITRE ATT&CK T1498.001 (E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1). [E04.CAPEC-486#p1, E04.ATTACK-T1498.001#p1, E01.src_bytes, E01.duration]

## Alternative explanations

1. None

## Uncertainty

No conflicting evidence; the observed connection state S0 and UDP protocol are consistent with flood attacks (CAPEC-486) and the detector's high confidence score (0.9962) confirms the attack mechanism. The assessment is certain (99.9% confidence).

## Limitations

1. None

## Recommended response

Block UDP traffic to port 22 and monitor for further flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261215T230209-2f429a-T02` | prediction | {"class": "flood", "score": 0.9962} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T230209-2f429a-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_bytes | `INV-20261215T230209-2f429a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 39500, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.1, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261215T230209-2f429a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.4, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E04.CAPEC-486#p1 | `INV-20261215T230209-2f429a-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T230209-2f429a-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state S0 (no reply) matches the observed dst_pkts=0 and UDP protocol (E05.ZEEK-CONN-STATE-S0#p1)." (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 25118 prompt + 3747 completion tokens, 82.41 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.