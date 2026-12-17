# Trace audit

## 1. LLM calls at the context limit (prompt >= 97% of num_ctx; input truncated)

| configuration | investigations | LLM calls | calls at limit | investigations at limit | max prompt tokens |
|---|---|---|---|---|---|
| agent_ministral3_3b_compact | 79 | 413 | 0 | 0 | 5137 |
| agent_ministral3_3b_compact__diagnostic__fail-explain_prediction | 11 | 82 | 0 | 0 | 4880 |
| agent_ministral3_3b_compact__setD | 300 | 1533 | 0 | 0 | 5884 |
| agent_ministral3_3b_compact__smoke | 1 | 6 | 0 | 0 | 4645 |
| agent_ministral3_3b_nodet | 85 | 324 | 0 | 0 | 4123 |
| agent_qwen3_0.6b_compact__smoke | 1 | 6 | 0 | 0 | 1518 |
| agent_qwen3_1.7b | 150 | 910 | 0 | 0 | 5457 |
| agent_qwen3_1.7b__dev | 6 | 51 | 0 | 0 | 4089 |
| agent_qwen3_1.7b__diagnostic__fail-explain_prediction | 30 | 210 | 0 | 0 | 4624 |
| agent_qwen3_1.7b__setB | 7 | 52 | 0 | 0 | 4735 |
| agent_qwen3_1.7b__setB2 | 75 | 509 | 0 | 0 | 5580 |
| agent_qwen3_1.7b__setB2_diagnostic__fail-explain_prediction | 10 | 72 | 0 | 0 | 4401 |
| agent_qwen3_1.7b__setC | 75 | 508 | 0 | 0 | 5578 |
| agent_qwen3_1.7b__setD | 300 | 1983 | 0 | 0 | 5590 |
| agent_qwen3_1.7b__setE | 300 | 1937 | 0 | 0 | 5835 |
| agent_qwen3_1.7b__smoke | 1 | 10 | 0 | 0 | 5430 |
| agent_qwen3_1.7b__smoke2 | 1 | 10 | 0 | 0 | 5408 |
| agent_qwen3_1.7b__smoke2__fail-explain_prediction | 1 | 14 | 0 | 0 | 5332 |
| agent_qwen3_1.7b__smoke__fail-explain_prediction | 1 | 10 | 0 | 0 | 4752 |
| agent_qwen3_1.7b_anchored__dev | 6 | 42 | 0 | 0 | 5840 |
| agent_qwen3_1.7b_anchored__setD | 300 | 2049 | 0 | 0 | 5829 |
| agent_qwen3_1.7b_anchored__setE | 300 | 2087 | 0 | 0 | 5788 |
| agent_qwen3_1.7b_cpu | 10 | 68 | 0 | 0 | 5309 |
| agent_qwen3_1.7b_nodet | 75 | 389 | 0 | 0 | 5167 |
| agent_qwen3_1.7b_v12__setC | 75 | 622 | 0 | 0 | 6704 |
| agent_qwen3_1.7b_v12__smoke | 2 | 17 | 0 | 0 | 5521 |
| agent_qwen3_1.7b_verbose | 131 | 748 | 14 | 8 | 8184 |
| agent_qwen3_1.7b_verbose__setB | 8 | 51 | 2 | 1 | 8100 |
| agent_qwen3_1.7b_verbose__setB2 | 76 | 466 | 4 | 4 | 8071 |
| agent_qwen3_4b__dev | 2 | 2 | 0 | 0 | 1195 |
| agent_qwen3_4b_compact | 75 | 389 | 7 | 7 | 8186 |
| agent_qwen3_4b_compact__diagnostic__fail-explain_prediction | 10 | 68 | 0 | 0 | 7847 |
| agent_qwen3_4b_compact__setD | 300 | 1568 | 4 | 4 | 8087 |
| agent_qwen3_4b_nodet | 75 | 391 | 0 | 0 | 6915 |
| agent_qwen3_4b_verbose | 75 | 421 | 14 | 14 | 8179 |
| infratest | 3 | 0 | 0 | 0 | 0 |
| scripted | 4 | 20 | 0 | 0 | 0 |
| scripted__devselftest | 2 | 12 | 0 | 0 | 0 |
| scripted__diagselftest__fail-explain_prediction | 2 | 20 | 0 | 0 | 0 |
| scripted__energytest | 1 | 3 | 0 | 0 | 0 |
| scripted__energytest2 | 3 | 18 | 0 | 0 | 0 |
| scripted__selftest | 3 | 18 | 0 | 0 | 0 |

## 2. Follow-up calls (standard runs with detector)

| subset | n | any follow-up | alt explain | alt retrieve | repeat inspect | abstain | nudged |
|---|---|---|---|---|---|---|---|
| all | 2655 | 1815 (68%) | 309 | 1759 | 21 | 319 | 547 |
| group:difficult | 332 | 248 (75%) | 51 | 244 | 1 | 67 | 105 |
| group:other | 2323 | 1567 (67%) | 258 | 1515 | 20 | 252 | 442 |
| margin<0.3 | 468 | 340 (73%) | 76 | 333 | 4 | 127 | 145 |
| margin>=0.3 | 2183 | 1475 (68%) | 233 | 1426 | 17 | 188 | 398 |

## 3. Example candidates (70)

- agent_ministral3_3b_compact/run1 INV-20261214T091106-7a40da case C012641: truth benign, detector benign (margin 0.064), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_ministral3_3b_compact/run1 INV-20261214T092316-f9ec8e case C090209: truth web, detector benign (margin 0.083), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 1/4
- agent_ministral3_3b_compact/run2 INV-20261214T092715-c3d00e case C012641: truth benign, detector benign (margin 0.064), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 1/4
- agent_ministral3_3b_compact/run2 INV-20261214T093735-7e0d1b case C196773: truth web, detector benign (margin 0.0189), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_ministral3_3b_compact/run3 INV-20261214T094456-69f1d7 case C012641: truth benign, detector benign (margin 0.064), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 2/4
- agent_ministral3_3b_compact/run3 INV-20261214T095023-59512e case C043590: truth flood, detector flood (margin 0.0366), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 3/4
- agent_ministral3_3b_compact/run3 INV-20261214T095415-786ac7 case C196773: truth web, detector benign (margin 0.0189), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 2/4
- agent_ministral3_3b_compact__setD/run1 INV-20261214T213501-cd2f9b case C156739: truth bruteforce, detector bruteforce (margin 0.2631), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 1/3
- agent_ministral3_3b_compact__setD/run1 INV-20261214T215651-8bbefd case C100818: truth web, detector web (margin 0.9993), agent abstain, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_ministral3_3b_compact__setD/run1 INV-20261214T220813-09ba20 case C187338: truth flood, detector flood (margin 0.8539), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 2/4
- agent_ministral3_3b_compact__setD/run1 INV-20261214T222122-ee4e77 case C080835: truth benign, detector benign (margin 0.2873), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 2/5
- agent_ministral3_3b_compact__setD/run2 INV-20261214T225943-5d4905 case C013918: truth flood, detector flood (margin 0.7478), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 3/4
- agent_ministral3_3b_compact__setD/run2 INV-20261214T232034-708787 case C080835: truth benign, detector benign (margin 0.2873), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 2/4
- agent_ministral3_3b_compact__setD/run3 INV-20261214T232614-2fc747 case C020581: truth flood, detector bruteforce (margin 0.3559), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_ministral3_3b_compact__setD/run3 INV-20261215T002042-2e648c case C080835: truth benign, detector benign (margin 0.2873), agent abstain, alt_explain True, repeat_inspect False, valid False, unsupported 2/4
- agent_qwen3_1.7b/run1 INV-20261212T152347-d8fdc4 case C216642: truth benign, detector benign (margin 0.9244), agent bruteforce, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b/run3 INV-20261213T161014-4f66af case C170499: truth web, detector web (margin 0.9993), agent benign, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b/run4 INV-20261213T165536-644162 case C027204: truth web, detector benign (margin 0.7615), agent web, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b/run7 INV-20261213T181107-effd53 case C096842: truth flood, detector benign (margin 0.7215), agent flood, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_qwen3_1.7b/run7 INV-20261213T181723-23fe98 case C114204: truth web, detector web (margin 0.9993), agent abstain, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b/run7 INV-20261213T182516-8c5e09 case C027204: truth web, detector benign (margin 0.7615), agent web, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b__setB/run1 INV-20261214T003357-ba866b case C157561: truth benign, detector benign (margin 1.0), agent bruteforce, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_qwen3_1.7b__setB/run3 INV-20261214T011538-662cfc case C172534: truth benign, detector benign (margin 0.8354), agent bruteforce, alt_explain True, repeat_inspect False, valid True, unsupported 0/6
- agent_qwen3_1.7b__setC/run3 INV-20261214T071854-7ae2fb case C039876: truth bruteforce, detector benign (margin 0.022), agent flood, alt_explain True, repeat_inspect False, valid False, unsupported 3/5
- agent_qwen3_1.7b__setC/run3 INV-20261214T074101-8d1097 case C100683: truth web, detector benign (margin 0.4343), agent flood, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_qwen3_1.7b__setD/run1 INV-20261214T190039-a578c6 case C165171: truth web, detector web (margin 0.9993), agent benign, alt_explain True, repeat_inspect False, valid False, unsupported 3/5
- agent_qwen3_1.7b__setD/run1 INV-20261214T190234-44f9c0 case C135543: truth web, detector web (margin 0.9987), agent benign, alt_explain True, repeat_inspect False, valid False, unsupported 1/6
- agent_qwen3_1.7b__setD/run1 INV-20261214T192430-a27b44 case C060030: truth benign, detector benign (margin 1.0), agent bruteforce, alt_explain True, repeat_inspect False, valid False, unsupported 1/3
- agent_qwen3_1.7b__setD/run2 INV-20261214T195555-725d13 case C004394: truth web, detector web (margin 0.9993), agent benign, alt_explain True, repeat_inspect False, valid False, unsupported 1/6
- agent_qwen3_1.7b__setD/run2 INV-20261214T202345-3ef7b7 case C027668: truth benign, detector benign (margin 0.4908), agent bruteforce, alt_explain True, repeat_inspect False, valid False, unsupported 2/4
- agent_qwen3_1.7b__setD/run3 INV-20261214T205518-7c10d8 case C048022: truth web, detector web (margin 0.9993), agent benign, alt_explain True, repeat_inspect False, valid True, unsupported 0/6
- agent_qwen3_1.7b__setD/run3 INV-20261214T211934-633592 case C060030: truth benign, detector benign (margin 1.0), agent bruteforce, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b__setD/run3 INV-20261214T212104-fcc686 case C027668: truth benign, detector benign (margin 0.4908), agent web, alt_explain True, repeat_inspect False, valid False, unsupported 5/5
- agent_qwen3_1.7b__setE/run1 INV-20261216T062929-574912 case C190168: truth bruteforce, detector benign (margin 0.4976), agent web, alt_explain True, repeat_inspect True, valid False, unsupported 1/5
- agent_qwen3_1.7b__setE/run1 INV-20261216T070653-676034 case C154090: truth web, detector web (margin 0.9993), agent benign, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b__setE/run1 INV-20261216T071136-64315e case C153607: truth web, detector web (margin 0.9945), agent benign, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b__setE/run1 INV-20261216T074249-bab213 case C113133: truth benign, detector benign (margin 0.992), agent web, alt_explain True, repeat_inspect False, valid False, unsupported 1/4
- agent_qwen3_1.7b__setE/run2 INV-20261216T090147-31ebef case C153607: truth web, detector web (margin 0.9945), agent benign, alt_explain True, repeat_inspect False, valid True, unsupported 0/5
- agent_qwen3_1.7b__setE/run2 INV-20261216T092325-069c52 case C059030: truth benign, detector benign (margin 0.3861), agent flood, alt_explain True, repeat_inspect False, valid False, unsupported 1/5
- agent_qwen3_1.7b__setE/run3 INV-20261216T100905-72eef7 case C190168: truth bruteforce, detector benign (margin 0.4976), agent web, alt_explain True, repeat_inspect True, valid False, unsupported 1/5
