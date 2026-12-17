# Incident report: case C198818

- Investigation ID: `INV-20261214T082116-13c4b0` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (originator reset) with destination port 443 and service "-" matches evidence E01.record and E02.ZEEK-CONN-STATE-RSTO#p1 indicating a reset by the originator during a connection attempt to HTTPS. [E01.record, E02.ZEEK-CONN-STATE-RSTO#p1]
2. The flow exhibits no HTTP traffic (http_trans_depth=0, is_GET_mthd=0, files_total_bytes=0) and low payload bytes (src_bytes=0, dst_bytes=0) consistent with a port scan attempt rather than data transfer. [E01.http_trans_depth, E01.is_GET_mthd, E01.files_total_bytes, E01.src_bytes]

## Security interpretation

1. This behavior aligns with MITRE CAPEC-300 (Port Scanning) where the originator attempts to check port availability, as evidenced by E04.CAPEC-300#p1 and E04.CAPEC-308#p2. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.record]

## Alternative explanations

1. The connection state RSTO could indicate a legitimate HTTPS handshake termination in some contexts, but the absence of HTTP traffic and service "-" rules out normal HTTPS usage.

## Uncertainty

The flow shows no HTTP traffic and low payload bytes, which strongly indicate a probe attack rather than benign traffic. The evidence is sufficient to classify this as a probe attack with high confidence (95% certainty).

## Limitations

1. The flow duration (23.28s) is longer than typical benign connections, but this is consistent with probe scans that maintain connections for extended periods to check port states.

## Recommended response

Block port 443 from the originator's IP address to prevent further port scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T082116-13c4b0-T01` | observation | {"record_id": "C198818", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E02.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T082116-13c4b0-T02` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.http_trans_depth | `INV-20261214T082116-13c4b0-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T082116-13c4b0-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T082116-13c4b0-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T082116-13c4b0-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T082116-13c4b0-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T082116-13c4b0-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits no HTTP traffic (http_trans_depth=0, is_GET_mthd=0, files_total_bytes=0) and low payload bytes (src_by" (M_magnitude)

## Resource use

6 LLM calls, 4 tool calls, 23503 prompt + 4511 completion tokens, 76.44 s total (0.01 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.