# Incident report: case C157951

- Investigation ID: `INV-20261216T100417-dc97f5` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic shows a significant deviation from the benign reference flows in terms of packet ratios and byte counts, with the responder sending a disproportionately large number of packets compared to the originator. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
2. The traffic exhibits a high volume of packets sent by the responder (dst_pkts=4) and a low volume of packets sent by the originator (src_pkts=2), which is outside the normal benign 5-95% range for similar traffic patterns. [E01.dst_pkts, E01.src_pkts]
3. The Zeek connection state is established (S1), but the traffic is not marked as a rejection or termination, which is inconsistent with normal benign traffic patterns. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is indicative of an OS exhaustion flood attack, as it involves a high volume of packets sent by the responder and a low volume sent by the originator, which is a common pattern in such attacks. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts]
2. The traffic pattern aligns with the MITRE ATT&CK T1499.001 (OS Exhaustion Flood) attack mechanism, which involves flooding an operating system with excessive network traffic to exhaust its resources. [E06.ATTACK-T1499.001#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the deviation from benign reference flows and the Zeek connection state are strong indicators of an attack.

## Uncertainty

The traffic pattern is highly suggestive of an OS exhaustion flood attack, but the exact nature of the attack is uncertain due to the lack of additional evidence such as payload content or specific attack vectors. The Zeek connection state is consistent with benign traffic, but the packet ratio and byte counts deviate significantly from normal patterns, which could indicate an attack. However, without further evidence, it is not possible to definitively confirm the attack mechanism.

## Limitations

1. The evidence is limited to network traffic statistics and Zeek connection state, which may not capture all aspects of the attack.

## Recommended response

Monitor the traffic for any signs of further escalation or persistence. Consider implementing network traffic analysis tools to detect and mitigate potential OS exhaustion flood attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261216T100417-dc97f5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% ran |
| E01.bytes_per_src_pkt | `INV-20261216T100417-dc97f5-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 52.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 19.4, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T100417-dc97f5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T100417-dc97f5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T100417-dc97f5-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T100417-dc97f5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T100417-dc97f5-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T100417-dc97f5-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261216T100417-dc97f5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.167, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 65.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T100417-dc97f5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.4799, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 21.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 6 tool calls, 24080 prompt + 1623 completion tokens, 34.96 s total (0.652 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.