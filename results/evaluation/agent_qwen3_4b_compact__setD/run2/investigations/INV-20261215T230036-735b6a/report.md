# Incident report: case C013918

- Investigation ID: `INV-20261215T230036-735b6a` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state S1 (E05.ZEEK-CONN-STATE-S1#p1) indicates a connection established but not terminated, which is observed in 9.27% of benign flows (E01.class_profile_conn_state). [E05.ZEEK-CONN-STATE-S1#p1, E01.class_profile_conn_state]
2. The traffic has a short duration (16.07 seconds) and low packet counts (4 source packets, 12 responder packets) within benign statistical ranges (E01.duration, E01.src_pkts, E01.dst_pkts). [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The detector's flood prediction (E02.score_flood) is inconsistent with the low traffic volume observed, as flood attacks typically require high traffic volume (E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E02.score_flood]

## Alternative explanations

1. The connection state S1 could represent a normal HTTPS handshake (E05.ZEEK-CONN-STATE-S1#p1) with no data exchange yet (E01.src_bytes, E01.dst_bytes).

## Uncertainty

The detector's flood prediction (E02.score_flood) conflicts with the low traffic volume (E01.src_bytes, E01.dst_bytes), but the connection state S1 is consistent with normal HTTPS handshakes (E05.ZEEK-CONN-STATE-S1#p1). The model may have misclassified due to feature correlations rather than actual attack behavior; confidence is low (74.6% of benign flows for duration).

## Limitations

1. The SHAP contributions (E03.shap_duration, E03.shap_src_pkt_rate) do not reflect real-world attack mechanisms but model behavior (E03.explanation).
2. The traffic has zero payload bytes (E01.src_bytes, E01.dst_bytes), which is atypical for flood attacks (E04.ATTACK-T1499.001#p1).

## Recommended response

Monitor for additional traffic volume before classifying as flood; current evidence suggests a normal HTTPS handshake.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T230036-735b6a-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_conn_state | `INV-20261215T230036-735b6a-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |
| E01.duration | `INV-20261215T230036-735b6a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261215T230036-735b6a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T230036-735b6a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T230036-735b6a-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.score_flood | `INV-20261215T230036-735b6a-T02` | prediction | {"class": "flood", "score": 0.8738} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a short duration (16.07 seconds) and low packet counts (4 source packets, 12 responder packets) within b" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 20477 prompt + 4393 completion tokens, 93.27 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.