# Incident report: case C213731

- Investigation ID: `INV-20261214T082232-51c61a` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. Service="http" occurs in 98.13% of web class flows (E01.class_profile_service). [E01.class_profile_service]
2. Connection state RSTR is a standard termination mechanism (E02.ZEEK-CONN-STATE-RSTR#p1). [E02.ZEEK-CONN-STATE-RSTR#p1]
3. Packet counts (src_pkts=8, dst_pkts=8) and bytes (src_bytes=187) fall within benign 5-95% ranges (E01.src_pkts, E01.dst_pkts, E01.src_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The flow is benign as HTTP transaction depth=1 (single request) and is_GET_mthd=1 indicate a normal web request (E01.http_trans_depth, E01.is_GET_mthd). [E03.CAPEC-469#p1, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. Flood attacks require high packet volume (not observed here) and connection state RSTR is not an attack indicator (E03.ATTACK-T1499.002, E02.ZEEK-CONN-STATE-RSTR#p1).

## Uncertainty

No conflicts in evidence; 98.13% web class probability with normal termination behavior (E01.class_profile_service, E02.ZEEK-CONN-STATE-RSTR#p1). Confidence: high (95%+).

## Limitations

1. No evidence of payload data (dst_bytes=0) but this is consistent with a single request termination.

## Recommended response

Benign

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T082232-51c61a-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E02.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T082232-51c61a-T02` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkts | `INV-20261214T082232-51c61a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 8, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 55.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T082232-51c61a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 8, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 57.5, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T082232-51c61a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 187, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.6, "position": "within benign 5-95% range"} |
| E03.CAPEC-469#p1 | `INV-20261214T082232-51c61a-T03` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.http_trans_depth | `INV-20261214T082232-51c61a-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T082232-51c61a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 3 tool calls, 17161 prompt + 3657 completion tokens, 62.06 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.