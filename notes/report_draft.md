# Report draft (working text, 14 Dec 2026)

Status: sections that do not depend on the night 14-15 Dec runs are drafted. `[PENDING: ...]` marks text that waits for
those runs (no-detector baseline, Ministral/Mistral, v12 on set C) or for the human audits (QA-4, QA-4B, QA-5).
`[CHECK: ...]` marks a fact to verify before submission. Every number is taken from `results/evaluation/analysis/
analysis.json`, `results/detector/SELECTION_REPORT.md` or the notes named in brackets; none is typed from memory.
Target length: 6 pages excluding references and appendices (about 3,300 words with 5 figures and 2 tables).

---

## Title
An evidence-traceable, locally run LLM agent for network intrusion investigation: what it adds to a detector,
what it costs, and where its justifications fail

## Abstract (about 150 words)
We build a lightweight tool-using agent (Qwen3-1.7B, 4-bit, run locally with Ollama) that investigates single
network flows from NetsLab-5GORAN-IDD with four tools: traffic inspection against a benign reference, a Random
Forest detector (test macro-F1 0.912, false-positive rate 13.5%), SHAP explanations and retrieval from a local
MITRE/Zeek/OWASP collection. A custom two-phase harness assigns evidence IDs, records every call in a JSONL trace,
enforces budgets and validates every claim with six deterministic checks. On 25 deliberately difficult held-out cases
and a replication on 25 unseen cases, the agent produced traceable reports but did not improve on the detector: it
corrected 5 of 85 detector errors and mostly repeated them. Shorter tool outputs cut prompt tokens by 24-28% and
modelled energy by 15-24% in every repeated run, at the price of more claims flagged as unsupported. Honest
abstention under missing evidence was enforced by the harness, not produced by the model. `[PENDING: one sentence
on the no-detector baseline, cross-family check and v12]`

## 1. Introduction
Intrusion detectors flag flows but do not explain whether an alert is credible. Analysts need the evidence behind an
alert: what was observed, how it differs from normal traffic, why the model decided, and what the observed behaviour
means in terms of known attack techniques. LLM agents can gather such evidence with tools and write a report, but
their text can sound convincing without being supported (hallucination), and small local models are weaker
reasoners. Our objective is therefore not only to build an agent, but to measure (i) whether its decisions add value
over the detector it uses, (ii) whether each claim in its report is traceable to evidence actually returned by a tool,
and (iii) what a resource-saving change costs in quality.

Contributions (worded as measurements, not as firsts):
1. A local, open-weights investigation agent with a harness that makes every claim traceable to an evidence ID and
   checks it automatically (numbers, SHAP direction, cited techniques, magnitude words, class match).
2. A pre-registered, paired and repeated (5 + 3 runs) evaluation, replicated on unseen cases, showing a robust
   resource saving from compact tool outputs and its faithfulness cost.
3. Evidence from a security setting that matches recent findings on agents deferring to tool outputs
   [Yang et al. 2026; Wang & Vemuri 2026]: the agent rarely corrects the detector's real errors.
   `[PENDING: no-detector result decides "blind" vs "no independent ability"]`
4. Evidence that honest abstention under missing evidence came from external enforcement, consistent with
   [Huang et al. 2024].

## 2. Scientific background
**Attack mechanisms in the dataset.** NetsLab-5GORAN-IDD (5G O-RAN testbed; Zeek conn/http/files logs) contains
benign traffic and four attack categories we use: flooding (DoS/DDoS; ATT&CK T1498/T1499), probing (scans;
T1046 Network Service Discovery, T1595 Active Scanning), brute force (T1110, password guessing) and web attacks
(SQL injection, XSS, directory brute force; T1190). Their flow-level signatures differ: floods and SYN scans leave
many short, often unanswered connections (Zeek conn_state S0: "connection attempt seen, no reply"); brute force
repeats complete authentication sessions to ssh/ftp; web attacks are mostly visible in payloads that flow statistics
do not contain, which bounds what any flow-level detector or agent can see.

**Tool use.** ReAct [Yao et al. 2023] interleaves reasoning with actions whose observations steer the next step.
Agents for intrusion detection with classifier, retrieval and memory tools have been proposed [IDS-Agent, Li et al.
2024, workshop], and LLMs have been used to explain flagged flows [eX-NIDS, Houssel et al. 2025, preprint]. We follow
this design but evaluate an aspect these works do not centre on: whether the agent's decision improves on its own
detector, and whether each claim is supported by the returned evidence.

**Explanations.** SHAP [Lundberg & Lee 2017] attributes a prediction to features; TreeExplainer computes exact
Shapley values for tree ensembles. Attributions describe model behaviour, not the real-world cause of traffic, and the
explained class and output scale must be stated. Explainable IDS work uses SHAP widely [Neupane et al. 2022].

**Judging justifications.** A faithful explanation reflects the evidence and reasoning actually used
[Jacovi & Goldberg 2020]. ALCE [Gao et al. 2023] evaluates citation quality automatically with an NLI model and
reports its agreement with humans; we use a deterministic, domain-specific alternative (section 3.5) and measure its
agreement with blind human labels. Two further risks guide the design: LLM agents tend to adopt tool outputs even when
wrong [Yang et al. 2026; Wang & Vemuri 2026], and LLMs struggle to self-correct without external feedback
[Huang et al. 2024]. Finally, LLM outputs vary between runs even at temperature 0 [He 2025; Yuan et al. 2025], and
single-run agent evaluations can mislead [Bjarnason et al. 2026], so we repeat runs.

## 3. Methodology

### 3.1 Data preparation (Part 1)
File `Network_Dataset.csv` (1,723,817 rows, 26 columns, SHA-256 656ff0fe...; CC BY 4.0). The CSV joins Zeek
conn.log with http.log and files.log, so 5,403 connections appear as 124,954 rows. Four audited preparation versions
(Table 1) removed leakage: v1 split by feature vector left 8.4% of test rows sharing a connection with training; v2
grouped by connection but one benign session supplied 60% of benign test rows and inflated scores (macro-F1 0.934);
v3 merged to one row per connection; v4 fixed a file-bytes overcount caused by the http x files cross-join. Final:
1,604,266 connections; zero shared feature vectors or connections across train/validation/test. IP addresses, source
port and label-derived fields are excluded. Preprocessing and the benign reference (percentiles of benign training
flows) are fitted on training data only. There is no timestamp column, so a temporal split was not possible.

### 3.2 Detector
Random Forest, 5 classes (DoS and DDoS merged: a single flow cannot reliably tell single- from multi-source flooding;
the mapped 6-class model scores the same), 38 features, chosen on validation macro-F1 over LightGBM. Model ID
`5class_rf-c7b89414e4e2`. Reproduction from the raw CSV gives identical data and predictions on Linux and on two
Windows laptops (`src/verify_reproduction.py`).

### 3.3 Agent and harness (Parts 2-3)
`[FIGURE: architecture — case ID -> phase 1 (LLM <-> 4 tools via harness; budgets, guards; evidence store with IDs;
trace.jsonl) -> phase 2 (schema-constrained assessment from an evidence index) -> structural check (+ v12 validator
feedback) -> validator (R,N,S,K,M,C) -> report.md / assessment.json / validation.json]`

- **Model:** Qwen3-1.7B (Apache 2.0), Q4_K_M GGUF, Ollama 0.40.22, model ID 8f68893c685c (weights SHA-256 3d0b7905...),
  temperature 0, seed 42, thinking off, context 8,192. Hardware: Lenovo LOQ 15AHP11, AMD Ryzen 7 250, NVIDIA RTX 5060
  Laptop GPU (8 GB, 115 W limit), 16 GB RAM, Windows 11. `[CHECK: RAM size if upgraded]`
- **Tools** (all execute code on the selected case): `inspect_traffic` (record, 16 key features with benign
  median/5-95% range/percentile, class profiles from training labels), `run_intrusion_detector` (class, scores,
  model ID), `explain_prediction` (SHAP, path-dependent TreeExplainer, probability scale, top features with
  direction), `retrieve_security_knowledge` (BM25 search, k1 = 1.5, b = 0.75, over 115 verbatim passages from 53 documents: MITRE
  ATT&CK, CAPEC, Zeek Conn::Info, OWASP; the agent chooses the topic, the tool adds the case's protocol, service and
  connection state).
- **Information boundary:** opaque case IDs, no labels, no IP addresses.
- **Two phases:** phase 1 gathers evidence with tool calls (required: all four tools); phase 2 writes the assessment
  as JSON under a schema enforced by constrained decoding, in which evidence IDs can only be IDs that were returned.
  The harness rejects assessments that lack evidence, cite no knowledge passage for the security interpretation, or
  decide without required evidence (decision must then be insufficient_evidence), with at most 2 corrections.
- **Budgets and failures:** 10 tool calls (per tool: detector 1, SHAP 2, inspect 2, retrieval 3), 14 LLM calls,
  60k tokens, 3,600 s; duplicate calls are not re-executed; calls for another case are refused; failed calls stay in
  the trace; an investigation without the required evidence is closed as incomplete.
- **Trace and rerun:** every event (LLM call with raw output, tool call with call ID, arguments, status, duration and
  result file, evidence IDs) is written to `trace.jsonl`; `src/investigate.py --case <ID>` reruns a case.
  `[CHECK: rerun command and sample files]`

### 3.4 Report format
Decision (benign / attack / insufficient_evidence), suspected class, severity, 2-4 key findings and 1-2 security
interpretations each with evidence IDs, alternatives, uncertainty, limitations and recommended response; rendered to
a readable incident report.

### 3.5 Validator and unsupported-claim rate
A claim is a key finding or security-interpretation statement. It is supported only if: R its evidence IDs resolve;
N every number appears in the cited evidence; S a stated SHAP direction matches the sign; K any ATT&CK/CAPEC ID is in a
cited passage and interpretations cite a passage; M magnitude words ("high", "low") agree with the cited feature's
position relative to the benign 5-95% range; C a claim naming one attack class cites a passage about that class.
Unsupported-claim rate = unsupported claims / all claims. The checks cannot judge meaning, so blind human audits
measure the validator's agreement with a human.

### 3.6 Efficiency improvement
Baseline (verbose): all 35 numeric features, full passages, full JSON tool results. Improved (compact): 16 key
features, passages clipped to 70 words, one line per evidence item (1.71x less tool text). Everything else identical.

### 3.7 Evaluation design (Part 4)
- **Cases:** set A, 25 test-split cases (seed 42), deliberately difficult (detector correct on 14/25), covering
  benign and all four classes; set B, 25 unseen cases with the same design (seed 43; detector correct on 15/25);
  set C, 25 sealed cases (seed 44) reserved for v12. Development used only validation cases.
- **Runs:** compact and verbose on the same case back to back in counterbalanced ABBA order; set A 5 runs (runs 3-7,
  new laptop), set B 3 runs. Diagnostic: explain_prediction disabled on 10 cases.
- **Metrics:** accuracy and macro-F1 with abstention counted wrong; FPR on benign cases; abstention; required-tool
  completion; reference resolution; unsupported-claim rate; tokens, latency, tool/LLM calls, peak memory, energy.
- **Energy:** CodeCarbon 3.3.3 per investigation: GPU power measured via NVML; CPU power modelled from load; RAM a
  fixed estimate (modelled). Warm-up excluded; detector training (29.8 s) reported separately.
- **Pre-registration:** hypotheses H1 (agent beats detector on detector-wrong cases), H2 (compact saves resources
  without losing more than 0.05 in accuracy or unsupported-claim rate) and H3 (honesty under missing evidence) were
  written before the runs; seven deviations (machine failure and change, repeated runs, new case sets, no-detector and
  cross-family runs, v12) are dated and recorded before their results (`notes/`).

## 4. Results

### 4.1 Detector
Test (33,437 connections): accuracy 0.928, macro-F1 0.912 (95% CI 0.908-0.915), FPR 13.5%, attack detection 95.9%;
per-class F1 benign 0.842, bruteforce 0.786, flood 0.954, probe 0.987, web 0.991; training-seed SD of macro-F1 0.0008.
Most errors are between benign and brute force (553 benign flows predicted brute force), consistent with session-level
label noise: the same devices produced benign and attack traffic. `[Table 1: preparation versions; Table/figure:
confusion matrix in appendix]`

### 4.2 Agent decisions (H1)
`[Figure 1: accuracy per run]` On set A the compact agent's accuracy ranged 0.40-0.56 over runs 3-7 (mean 0.50) and
the verbose agent's 0.36-0.64 (mean 0.53), against 0.56 for the detector alone; on set B compact scored 0.52 in all
three runs and verbose 0.44-0.54, against 0.60. FPR was high for every system on these difficult benign cases
(compact mean 0.43 on set A, 0.61 on set B; detector 0.33 and 0.50). `[Figure 3]` When the detector was wrong, the
compact agent corrected it in 3 of 55 investigations on set A and 2 of 30 on set B, and repeated the detector's wrong
label in 41 and 25; when the detector was right it changed a correct label to a wrong one in 6 of 70 and 2 of 45.
No agent-vs-detector difference was significant (exact McNemar: compact p >= 0.125 in every run; verbose run 3 p = 0.06). H1 is not supported. Per class
`[Figure 4]`, the agent loses most on benign traffic (0.43 vs 0.67), and web attacks are hard for all systems (about
0.33) because their signature is in payloads that flow features do not contain.

### 4.3 Evidence and justification quality
All required tools were completed in 100% of complete investigations `[CHECK exact share]`; reference resolution is
1.0 by construction (constrained decoding) and is therefore not interpreted as quality. The validator flagged 24% of
compact and 22% of verbose claims as unsupported in the pre-registered run 3, and 27% vs 20% over runs 3-7; on set B
41% vs 30%. Compact was higher in 8 of 8 runs, but per case the difference was not significant (set A p = 0.33, set B
p = 0.13). Most flagged compact claims failed only the class-match check (19 of 31 in run 3) or only the magnitude
check (10); verbose failures were spread over numbers, magnitude and class. `[PENDING: QA-4 and QA-4B — validator
agreement with blind human labels (kappa, precision, recall) and human-judged unsupported rates]`
`[PENDING: manual audit summary — representative benign, attack and difficult cases: numerical accuracy, SHAP
agreement, passage support, alternatives/uncertainty; examples of semantic errors the validator cannot catch, e.g.
"S0 suggests brute-forcing login credentials" when S0 means no reply]`

### 4.4 Diagnostic: explanation tool disabled (H3)
With explain_prediction disabled, every investigation ended as insufficient evidence or incomplete (set A runs 3-5:
30/30; set B: 10/10; 4B: 10/10) and no SHAP evidence was cited. But the agent's first submitted decision was already
insufficient_evidence in only 4 of 30 (set A) and 1 of 10 (set B) investigations; the harness needed 28 and 9
rejections. H3 holds for the system, not for the model: honesty was enforced.
`[PENDING: Ministral diagnostic]`

### 4.5 Quality-resource trade-off (H2)
`[Figure 2]` Compact used fewer prompt tokens in 8 of 8 runs (set A pooled -28%, set B -24%; Wilcoxon p < 0.001 in run 3 and in both pooled
per-case tests), less latency (-13%, p < 0.001; -6.5%, p = 0.03) and less energy (-24%, -16%; GPU measured, CPU and RAM modelled). Accuracy did not
fall (difference +0.04, 95% CI -0.08 to +0.20 in run 3), but the unsupported-claim rate rose in every run, so H2 is
supported for resources and only partly for quality. Peak memory (8-10 GB, Python + model server) did not follow model
size and is not used for conclusions. Qwen3-4B (exploratory, 3 runs): compact again cheaper in 3/3 runs, with a lower
unsupported-claim rate in 3/3 runs, the opposite of 1.7B; about 86 s per investigation.

### 4.6 Repeatability
Labels agreed between runs in 80% (compact, kappa 0.74) and 63% (verbose, kappa 0.54) of pairs on set A and 87% vs
60% on set B; no investigation was token-identical across all runs. Run 3 alone favoured compact on accuracy and
run 4 favoured verbose. A CPU-only test also varied (labels equal in 3 of 5 cases), so GPU nondeterminism alone does
not explain it; the cause in our single-user setup is not identified.

### 4.7 No-detector baseline and other model families
`[PENDING: Deviation 7 — Q1 accuracy without detector vs majority baseline; Q2 D1-D4 and verdict by the fixed rule;
Q3 Ministral 3 3B and Mistral 7B corrections vs Qwen3-4B]`

### 4.8 v12: validator in the loop
`[PENDING: set C — unsupported-claim rate v11 vs v12 (validator), cost of the extra round, decisions; QA-5 human
audit decides whether faithfulness really improved]`

## 5. Discussion
- **Why the agent defers.** The detector is the agent's strongest evidence, and its other tools (features, SHAP)
  derive from the same features, so on many cases it may have no independent signal to overrule the detector.
  `[PENDING: the no-detector baseline tests this]` Development traces show the failure mode clearly: the agent
  rationalised a wrong brute-force label with "S0 suggests brute-forcing login credentials" although S0 means no reply
  was seen, and called values "high" that the evidence placed inside the benign range.
- **What the validator can and cannot see.** It catches wrong numbers, wrong SHAP directions, mismatched magnitude
  words and class-irrelevant citations, but not wrong meaning. Its class-match check is deliberately strict and its
  magnitude check works per sentence, both sources of false positives. `[PENDING: QA results quantify this]`
- **Efficiency lesson.** Shorter tool outputs are a reliable saving, but they removed context the small model used to
  ground its wording; the effect on faithfulness depended on model size (worse for 1.7B, better for 4B).
- **Measurement limitations.** 25 cases per set (wide intervals); deliberately difficult cases, so accuracy is not an
  estimate for typical traffic; energy partly modelled (CPU, RAM); one machine change (Deviation 2; reproduction
  check passed on the new machine); run-to-run variation at temperature 0.
- **Honesty by construction.** The structural guarantees (traceable IDs, enforced abstention) came from the harness.
  For a security tool this is the right place for them, but it means model improvements must be judged separately.

## 6. Conclusion
`[Write after PENDING items: 4-5 sentences — traceable reports are achievable locally on a laptop; the small agent
did not improve on the detector; compact outputs save resources at a faithfulness cost; honesty must be enforced;
next steps: independent evidence sources (flow aggregation), stronger local models, validator-in-the-loop with human
audit.]`

## References (verified, see notes/related_work.md)
- Bjarnason, Silva, Monperrus. On Randomness in Agentic Evals. arXiv:2602.07150, 2026 (preprint).
- Civciss, Ravihansa, Abed Zadeh, Sandeepa, Liyanage. Silent Signals, Loud Threats: Using dApps for Radio Signal
  Intelligence-based Intrusion Detection in 5G O-RAN. IEEE GLOBECOM 2025. (dataset)
- CodeCarbon. Methodology documentation. `[CHECK: URL]`
- Gao, Yen, Yu, Chen. Enabling Large Language Models to Generate Text with Citations. EMNLP 2023.
- He and Thinking Machines Lab. Defeating Nondeterminism in LLM Inference. Blog, Sep 2025.
- Houssel, Layeghy, Singh, Portmann. eX-NIDS. arXiv:2507.16241, 2025 (preprint).
- Huang et al. Large Language Models Cannot Self-Correct Reasoning Yet. ICLR 2024.
- Jacovi, Goldberg. Towards Faithfully Interpretable NLP Systems. ACL 2020. `[CHECK]`
- Li, Xiang, Bastian, Song, Li. IDS-Agent. NeurIPS 2024 Workshops (OWA).
- Lundberg, Lee. A Unified Approach to Interpreting Model Predictions. NeurIPS 2017. `[CHECK]`
- MITRE ATT&CK T1046, T1110, T1190, T1498, T1499, T1595; MITRE CAPEC; Zeek Conn::Info; OWASP cheat sheets
  (knowledge/SOURCES.md).
- Neupane et al. Explainable Intrusion Detection Systems (X-IDS): A Survey. IEEE Access 10, 2022.
- Qwen Team. Qwen3 Technical Report. arXiv:2505.09388, 2025. `[CHECK]`
- Wang, Vemuri. When the Tool Decides: LLM Agents Defer Blindly to Graph Neural Network Tools. arXiv:2606.14476,
  2026 (preprint).
- Yang, Song, Kim, Song, Park, Jo. Agents' Overreliance on Unreliable Tools. arXiv:2609.05587; NeurIPS 2026 workshop.
- Yao et al. ReAct: Synergizing Reasoning and Acting in Language Models. ICLR 2023.
- Yuan et al. Understanding and Mitigating Numerical Sources of Nondeterminism in LLM Inference. NeurIPS 2025.
