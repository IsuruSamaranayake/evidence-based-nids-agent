# Incident report: case C215441

- Investigation ID: `INV-20261216T011617-9e69fb` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The flow C215441 exhibits a long duration (292.6 seconds) significantly above the benign 95th percentile (0.2791 seconds) and high source bytes (79,000) above the benign 95th percentile (15,000). [E01.duration, E01.src_bytes]
2. The flow uses UDP protocol with connection state S0 (no reply) and port 22, which aligns with flood attack characteristics as documented in MITRE ATT&CK T1498.001 and CAPEC-486. [E01.record, E05.ZEEK-CONN-STATE-S0#p1, E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1]

## Security interpretation

1. This traffic matches a UDP flood attack mechanism where high-volume packets are sent without responses, overwhelming network resources as described in MITRE ATT&CK T1498.001 and CAPEC-486. [E04.ATTACK-T1498.001#p1, E04.CAPEC-486#p1, E01.record, E01.src_bytes, E01.duration]

## Alternative explanations

1. No alternative explanations were identified; benign flows show short durations and responses, while flood attacks consistently exhibit high volume without replies.

## Uncertainty

No conflicting evidence; all observations align with flood attack characteristics. Confidence: high (99.61% model score).

## Limitations

1. No evidence of actual system impact or victim identification

## Recommended response

Block port 22 UDP traffic to mitigate flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T011617-9e69fb-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 292.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T011617-9e69fb-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 79000, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.8, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261216T011617-9e69fb-T01` | observation | {"record_id": "C215441", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 22} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T011617-9e69fb-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ATTACK-T1498.001#p1 | `INV-20261216T011617-9e69fb-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.CAPEC-486#p1 | `INV-20261216T011617-9e69fb-T04` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 13392 prompt + 2344 completion tokens, 45.38 s total (0.396 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.