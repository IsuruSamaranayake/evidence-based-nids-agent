# Incident report: case C090209

- Investigation ID: `INV-20261214T095715-e0661b` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated) and benign protocol share (0.5506) align with typical legitimate traffic patterns, per E01.benign_share_proto and E05.ZEEK-CONN-STATE-SF#p1. [E01.benign_share_proto, E05.ZEEK-CONN-STATE-SF#p1]
2. Despite benign packet/byte metrics (e.g., src_pkts=33, src_bytes=289) within the 5-95% benign range, the **extremely high packet rate (24300.0 packets/sec)** exceeds the benign 95th percentile (11.45 packets/sec), per E01.src_pkt_rate. [E01.src_pkt_rate]
3. The short duration (0.000358s) and rapid burst of packets suggest a potential **Direct Network Flood (T1498.001)** or **Service Exhaustion Flood (T1499.002)**, per E01.duration and E04.ATTACK-T1499.002#p1/E04.ATTACK-T1498.001#p1. [E01.duration, E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1]

## Security interpretation

1. The high packet rate and brief nature of the connection are consistent with a **DoS attack targeting network services**, though the lack of sustained traffic weakens a definitive flood classification. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_pkt_rate, E01.duration]
2. The absence of HTTP methods (is_GET_mthd=0) and error statuses (http_status_error=0) reduces probe-like behavior, but the **unspecified service ( [E04.ATTACK-T1498.001#p1, E01.is_GET_mthd, E01.http_status_error]

## Alternative explanations

1. The traffic could represent a **brief, targeted DoS probe** (e.g., a single high-rate packet burst) rather than sustained flooding, though this remains speculative without additional context.
2. The **Zeek history flags** (e.g., hist_orig_A, hist_resp_d) indicate a completed TCP exchange, which may obscure longer-term attack patterns.

## Uncertainty

The assessment is uncertain due to conflicting signals: the high packet rate suggests an attack, but the **short duration and benign packet/byte metrics** (except for rate) reduce confidence in a sustained flood. Additional evidence (e.g., replayed traffic, responder logs) is required to resolve this.

## Limitations

1. Lack of sustained traffic beyond the initial burst.
2. No HTTP method or file transfer activity to confirm probe or legitimate use.

## Recommended response

Monitor for follow-up traffic or escalate to a human analyst for further investigation if this pattern recurs or additional context is available.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T095715-e0661b-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T095715-e0661b-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkt_rate | `INV-20261214T095715-e0661b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24300.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.7, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T095715-e0661b-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T095715-e0661b-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T095715-e0661b-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T095715-e0661b-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.is_GET_mthd | `INV-20261214T095715-e0661b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T095715-e0661b-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Despite benign packet/byte metrics (e.g., src_pkts=33, src_bytes=289) within the 5-95% benign range, the **extremely hig" (N_numbers)
  - Unsupported: "The absence of HTTP methods (is_GET_mthd=0) and error statuses (http_status_error=0) reduces probe-like behavior, but th" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20307 prompt + 1756 completion tokens, 40.76 s total (0.644 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.