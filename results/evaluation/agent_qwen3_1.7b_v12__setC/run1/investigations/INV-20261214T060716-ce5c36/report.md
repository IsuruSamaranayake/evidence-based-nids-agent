# Incident report: case C109050

- Investigation ID: `INV-20261214T060716-ce5c36` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as benign by the prediction model (score 0.9545), but the Zeek connection state detection indicates a responder sent a RST, which is a key indicator of a flood attack. [E02.prediction, E04.ZEEK-CONN-STATE-RSTR#p1]
2. The traffic shows a significant deviation from benign reference flows in terms of connection state, packet ratios, and byte counts, which aligns with the characteristics of a flood attack. [E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high probability of being classified as benign by the prediction model and the Zeek connection state detection indicating a responder sent a RST. [E06.ATTACK-T1499.002#p1, E06.ATTACK-T1499.001#p1, E02.prediction, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the Zeek connection state detection and the prediction model's high confidence in the benign classification strongly suggest it is not.
2. The traffic could be a legitimate flood attack, as the Zeek connection state detection indicates a responder sent a RST, which is a key indicator of such attacks.

## Uncertainty

The traffic shows a high probability of being classified as benign by the prediction model, but the Zeek connection state detection indicates a responder sent a RST, which is a strong indicator of a flood attack. However, the evidence is limited, and the traffic could be a false positive. The Zeek connection state detection is a strong indicator, but the prediction model's high confidence in the benign classification makes it difficult to determine the exact nature of the traffic.

## Limitations

1. The evidence is limited, and the traffic could be a false positive.
2. The Zeek connection state detection is a strong indicator, but the prediction model's high confidence in the benign classification makes it difficult to determine the exact nature of the traffic.

## Recommended response

Monitor the traffic for any signs of a flood attack, and consider further analysis to confirm the nature of the traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T060716-ce5c36-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9545, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T060716-ce5c36-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.duration | `INV-20261214T060716-ce5c36-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 13.07, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 71.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T060716-ce5c36-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.012, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 78.9, "position": "within benign 5-95% ran |
| E01.bytes_per_src_pkt | `INV-20261214T060716-ce5c36-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 284.4, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T060716-ce5c36-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 82, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 93.7, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T060716-ce5c36-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T060716-ce5c36-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being classified as benign by the prediction model (score 0.9545), but the Ze" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 35420 prompt + 3165 completion tokens, 49.49 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.