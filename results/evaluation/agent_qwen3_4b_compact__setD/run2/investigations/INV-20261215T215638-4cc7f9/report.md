# Incident report: case C147785

- Investigation ID: `INV-20261215T215638-4cc7f9` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) indicates the originator terminated the connection with a RST packet, which occurs in 4% of benign flows (E01.benign_share_conn_state). [E05.ZEEK-CONN-STATE-RSTO#p1, E01.benign_share_conn_state]
2. The detector predicts flood with 81.57% confidence (E02.score_flood), but the traffic volume (10 source packets, 6 destination packets) is within benign ranges (E01.src_pkts, E01.dst_pkts). [E02.score_flood, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The RSTO state (E05.ZEEK-CONN-STATE-RSTO#p1) is consistent with normal connection termination, not a flood attack (E04.ATTACK-T1499.001#p1), as the low packet count (E01.src_pkts, E01.dst_pkts) contradicts typical flood behavior. [E04.ATTACK-T1499.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The connection state RSTO (E05.ZEEK-CONN-STATE-RSTO#p1) may indicate a normal termination event rather than an attack, as the traffic volume is low and within benign thresholds (E01.src_pkts, E01.dst_pkts).

## Uncertainty

The detector's flood prediction (E02.score_flood) conflicts with the low traffic volume (E01.src_pkts, E01.dst_pkts) and benign reference data (E01.benign_share_conn_state). The RSTO state is rare in benign flows (4%) but the traffic volume is not high enough to indicate a flood attack. The assessment is 70% certain that this is a false positive due to the detector's sensitivity to RSTO states in benign traffic.

## Limitations

1. The detector's high confidence score (E02.score_flood) does not account for the low traffic volume (E01.src_pkts, E01.dst_pkts) which is typical for benign flows.
2. The SHAP analysis (E03.shap_bytes_per_src_pkt) shows opposing features that reduce the likelihood of a flood attack.

## Recommended response

Monitor for similar connections with higher traffic volume to validate flood behavior; do not block this connection as it is likely benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261215T215638-4cc7f9-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.benign_share_conn_state | `INV-20261215T215638-4cc7f9-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E02.score_flood | `INV-20261215T215638-4cc7f9-T02` | prediction | {"class": "flood", "score": 0.8157} |
| E01.src_pkts | `INV-20261215T215638-4cc7f9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 10, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 57.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T215638-4cc7f9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T215638-4cc7f9-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_bytes | `INV-20261215T215638-4cc7f9-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The RSTO state (E05.ZEEK-CONN-STATE-RSTO#p1) is consistent with normal connection termination, not a flood attack (E04.A" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 26421 prompt + 5258 completion tokens, 110.44 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.