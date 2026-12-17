# Incident report: case C090209

- Investigation ID: `INV-20261214T090425-3ea627` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E03.ZEEK-CONN-STATE-SF#p1) and service '-' (E01.benign_share_service) indicate a non-standard flow with high probability of being a probe or flood attack based on class profiles (E01.class_profile_service). [E03.ZEEK-CONN-STATE-SF#p1, E01.benign_share_service]
2. The extremely high source packet rate (24300 pps) (E01.src_pkt_rate) is above the 95th percentile of benign flows (1182 pps) (E01.src_pkt_rate), indicating a potential flood attack. [E01.src_pkt_rate]
3. The connection duration (0.000358s) is below the 5th percentile of benign flows (0.000422s) (E01.duration), suggesting a short-lived burst consistent with a flood attack. [E01.duration]

## Security interpretation

1. The high source packet rate (E01.src_pkt_rate) aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1499.002 (Service Exhaustion Flood) mechanisms that require high-volume traffic to exhaust system resources (E02.ATTACK-T1499.001#p1, E02.ATTACK-T1499.002#p1). [E02.ATTACK-T1499.001#p1, E02.ATTACK-T1499.002#p1, E01.src_pkt_rate]

## Alternative explanations

1. The service '-' (E01.benign_share_service) has a higher class profile for probe (0.9862) than flood (0.8448) (E01.class_profile_service), but the packet rate is a stronger indicator of flood.
2. The connection state SF (E03.ZEEK-CONN-STATE-SF#p1) is normal for benign flows, but the high packet rate suggests an attack rather than normal use.

## Uncertainty

The class profile for service '-' shows probe is more common (0.9862) than flood (0.8448), but the high packet rate (24300 pps) is significantly above benign (95th percentile 1182 pps) and the short duration (0.000358s) below benign 5th percentile (0.000422s), making flood the most likely attack. Confidence: high (90%+).

## Limitations

1. The connection state SF is normal for benign flows (E03.ZEEK-CONN-STATE-SF#p1), but the flow's behavior (high packet rate) suggests an attack.

## Recommended response

Block traffic to port 8080 (E01.class_profile_dst_port) and monitor for further flood activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T090425-3ea627-T03` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_service | `INV-20261214T090425-3ea627-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.src_pkt_rate | `INV-20261214T090425-3ea627-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T090425-3ea627-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E02.ATTACK-T1499.001#p1 | `INV-20261214T090425-3ea627-T02` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E02.ATTACK-T1499.002#p1 | `INV-20261214T090425-3ea627-T02` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 3 tool calls, 23123 prompt + 4895 completion tokens, 78.81 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.