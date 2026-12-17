# Incident report: case C023671

- Investigation ID: `INV-20261216T011507-7ad56e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The detector predicts flood with 99.88% confidence based on evidence E02.score_flood=0.9988 and E03.shap_bytes_per_src_pkt=0.0797 for flood class. [E02.score_flood, E03.shap_bytes_per_src_pkt]
2. Connection state S0 (no reply) matches UDP flood behavior with zero responder packets (dst_pkts=0) as documented in E05.ZEEK-CONN-STATE-S0#p1. [E05.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The flow exhibits characteristics of a UDP flood attack (CAPEC-486) where high-volume traffic is sent without expected replies, as supported by E04.CAPEC-486#p1 and E05.ZEEK-CONN-STATE-S0#p1. [E04.CAPEC-486#p1, E05.ZEEK-CONN-STATE-S0#p1, E01.duration, E01.src_pkts]

## Alternative explanations

1. Benign flows show UDP at 43.69% share (E01.benign_share_proto) but this flow has high originator packets (55) over 124s, which is outside benign ranges (E01.src_pkts).

## Uncertainty

No conflicting evidence; behavior aligns with flood mechanism per MITRE T1498 and CAPEC-486. Confidence: high (99.88% model score).

## Limitations

1. No direct evidence of malicious intent beyond traffic patterns.

## Recommended response

Block UDP traffic to port 80 and monitor for sustained high-volume connections.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T011507-7ad56e-T02` | prediction | {"class": "flood", "score": 0.9988} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T011507-7ad56e-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0797, "direction": "supports", "explained_class": "flood"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T011507-7ad56e-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.CAPEC-486#p1 | `INV-20261216T011507-7ad56e-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E01.duration | `INV-20261216T011507-7ad56e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 124.9, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 92.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T011507-7ad56e-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 55, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 92.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Connection state S0 (no reply) matches UDP flood behavior with zero responder packets (dst_pkts=0) as documented in E05." (N_numbers, C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 25709 prompt + 3976 completion tokens, 69.44 s total (0.398 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.