# Related work: verified references and critical check

Written 14 Dec 2026, 07:30 Colombo, before any set B or v12 results exist.
Purpose: list only references whose existence, venue and claims I checked against the
source page, say how strong each source is, and say honestly how each one relates to our
results (supports / is consistent with / does NOT support).

Legend for trust level:
- **A** = peer-reviewed main venue (journal or main conference track)
- **B** = peer-reviewed workshop paper
- **C** = preprint (arXiv, not yet peer reviewed) or technical blog by a credible lab
- **D** = issue tracker / forum (anecdotal; use only as a pointer, never as evidence)

---

## 1. Corrections to what I said earlier (chat, 14 Dec 07:17)

The critical check changed four things. These corrections take priority over the chat text.

1. **IDS-Agent is a workshop paper, not a NeurIPS main-track paper.**
   It appeared at the NeurIPS 2024 Workshops (OWA). "First AI agent for intrusion detection"
   is the authors' own claim and should be quoted as theirs, not repeated as fact.
2. **Our "agent rarely corrects the detector" result is NOT new.** Directly relevant 2026 work
   already measures agents deferring to tool outputs (section 3.3). Our contribution is a
   replication in a new domain (NIDS, local small model, real detector errors, not
   artificially corrupted tool outputs), not a new phenomenon.
3. **Our "single runs can reverse conclusions" result is NOT new.** Agent-evaluation variance at
   temperature 0 is already documented (section 3.4). We confirm it in a security-agent setting.
4. **"Lost in the Middle" does not support our compact-vs-verbose result.** That paper is about
   where relevant information sits in long contexts; our prompts are short (a few thousand
   tokens) and compact did not robustly improve accuracy (pooled runs 3-7: compact 0.504,
   verbose 0.528). It can be cited only as background motivation, with this caveat, or dropped.

Also: the anchoring papers fit less well than the tool-deference papers. Anchoring studies use
numeric hints in question prompts; our setting is an agent receiving a classifier label from a
tool. Prefer the tool-deference literature (3.3) and use anchoring at most as one line of context.

---

## 2. Reference table

| # | Reference | Venue (verified) | Trust | What it actually shows | How we use it | Fit |
|---|---|---|---|---|---|---|
| R1 | Neupane, Ables, Anderson, Mittal, Rahimi, Banicescu, Seale. *Explainable Intrusion Detection Systems (X-IDS): A Survey of Current Methods, Challenges, and Opportunities.* IEEE Access 10:112392-112415, 2022. doi:10.1109/ACCESS.2022.3216617 | IEEE Access (journal) | A | Survey of XAI for IDS, incl. SHAP-based frameworks; recommends defining explainability for IDS, tailoring explanations to stakeholders, and designing metrics to evaluate explanations. | Motivation; SHAP as an evidence tool; our metrics answer their "need metrics" call. | Good |
| R2 | Li, Xiang, Bastian, Song, Li. *IDS-Agent: An LLM Agent for Explainable Intrusion Detection in IoT Networks.* NeurIPS 2024 Workshops (OWA). | Workshop | B | ReAct-style LLM agent with IDS tools (preprocessing, classification, knowledge/memory retrieval) that labels traffic and explains. | Closest system design to ours. We differ: local open 1.7B/4B model, evidence IDs + deterministic validator, and we measure whether the agent adds value over the detector. | Good |
| R3 | Houssel, Layeghy, Singh, Portmann. *eX-NIDS: A Framework for Explainable Network Intrusion Detection Leveraging LLMs.* arXiv:2507.16241, 2025. | Preprint ("submitted to Elsevier"); no published version found | C | LLM explains flows already flagged by a NIDS, with prompts augmented by network context and threat intelligence; evaluated with Llama 3 and GPT-4. | Related "detector decides, LLM explains" design. Note they use a proprietary model (GPT-4); we use only local open models. | Good, but cite as preprint |
| R4 | Gao, Yen, Yu, Chen. *Enabling Large Language Models to Generate Text with Citations (ALCE).* EMNLP 2023, pp. 6465-6488. doi:10.18653/v1/2023.emnlp-main.398 | EMNLP main | A | Benchmark for citation quality; citation recall/precision judged by an NLI model (TRUE); reports the automatic metric's agreement with human labels (85.1% for recall, 77.6% for precision). | Our validator follows the same idea (each claim must be supported by cited evidence) but is rule-based, deterministic and domain-specific instead of NLI-based. ALCE's human-agreement figures give a reference point for our QA-4/QA-4B validator-vs-human agreement. | Good. Do NOT call our validator "stricter": its precision is unknown until QA-4/QA-4B are labelled. |
| R5 | Huang, Chen, Mishra, Zheng, Yu, Song, Zhou. *Large Language Models Cannot Self-Correct Reasoning Yet.* ICLR 2024. arXiv:2310.01798 | ICLR main | A | Without external feedback, LLMs struggle to self-correct reasoning and can get worse. | Supports H3 interpretation (honesty came from harness rejections, not the model) and motivates v12 using an external validator as feedback. | Good |
| R6 | Yang, Song, Kim, Song, Park, Jo. *Agents' Overreliance on Unreliable Tools* (listed at NeurIPS 2026 as *Agents Trust Tools Too Much: Measuring Reliance on Unreliable Tools*). arXiv:2609.05587 | NeurIPS 2026 workshop (Interpreting Agent Behavior) | B | 14 LLMs, 3 tools with corrupted returns; mean adoption of corrupted content above one third for every tool, 68.0% for web search; corrupted returns often override answers the agent would get right without tools. | Main prior work for H1 (deference). | Very good |
| R7 | Wang, Vemuri. *When the Tool Decides: LLM Agents Defer Blindly to Graph Neural Network Tools, and Stronger Backbones Defer More.* arXiv:2606.14476, 2026. | Preprint (venue not stated) | C | ReAct agent (Qwen2.5 0.5B-7B) + frozen GNN tool: at 7B the agent agrees with the GNN 97.6-99.2% of the time; deference cost does not shrink with scale. Authors note the near-total deference looks partly Qwen-specific (Mistral/OLMo defer only partly). | Closest analogue to H1: an agent given a learned classifier as a tool mostly repeats it. Also warns our result may be partly Qwen-family-specific (we use Qwen3). | Very good, cite as preprint |
| R8 | Bjarnason, Silva, Monperrus. *On Randomness in Agentic Evals.* arXiv:2602.07150, 2026. | Preprint | C | SWE-bench agents: single-run pass@1 varies 2.2-6.0 points across runs; variance persists at temperature 0; recommends multiple runs and power analysis. | Prior work for our run-to-run variability finding and for our choice of 5 repeated runs. | Very good, cite as preprint |
| R9 | Yuan, Li, Ding, Xie, Li, Zhao, Wan, Shi, Hu, Liu. *Understanding and Mitigating Numerical Sources of Nondeterminism in LLM Inference* (v1 title: *Give Me FP32 or Give Me Death?*). NeurIPS 2025. arXiv:2506.09501 | NeurIPS main (oral) | A | Changing batch size, GPU count or GPU type changes greedy outputs, especially for reasoning models (up to 9% accuracy variation); root cause traced to floating-point non-associativity at limited precision. | Supports our machine-change caution (Deviation 2) and CPU-vs-GPU differences. **Caveat:** it explains differences when the configuration changes; our run-to-run variation happened with the same configuration, so it does not by itself explain that. | Partial |
| R10 | He and Thinking Machines Lab. *Defeating Nondeterminism in LLM Inference.* Thinking Machines blog (Connectionism), Sep 2025. | Technical blog | C | Main cause of temperature-0 nondeterminism in serving engines is lack of batch invariance: varying server load changes batch size and the reduction order; not GPU-specific. | Explains why "GPU nondeterminism" is the wrong explanation and why our CPU test also varied. **Caveat:** its main mechanism is load from other users; our Ollama setup is single-user. A within-request analogue (prompt-cache reuse changing how many tokens are processed per step) is our hypothesis, not shown by this source. | Partial |
| R11 | Liu, Lin, Hewitt, Paranjape, Bevilacqua, Petroni, Liang. *Lost in the Middle: How Language Models Use Long Contexts.* TACL 12:157-173, 2024. doi:10.1162/tacl_a_00638 | TACL (journal) | A | Performance drops when relevant information is in the middle of long contexts. | Background only (see correction 4). | Weak; optional |
| R12 | Lou, Sun. *Anchoring bias in large language models: an experimental study.* Journal of Computational Social Science 9(1), 2026. doi:10.1007/s42001-025-00435-2 | Journal | A (but small study) | LLM answers shift with biased numeric hints; CoT, reflection and "ignore the hint" prompts are not enough to remove it. | One line of context for H1; tool-deference work (R6, R7) is the better fit. | Weak; optional |
| R13 | ggml-org/llama.cpp GitHub issues on CPU determinism (e.g. multithreaded CPU inference nondeterministic; single-thread workaround). | Issue tracker | D | Anecdotal reports that multithreaded CPU inference is not always deterministic at temperature 0. | Only as a pointer for a second hypothesis for our CPU test (multithreaded reductions). Do not cite as evidence in the report. | Pointer only |

Still to add from standard sources (well known, verify the exact citation when writing):
ReAct (Yao et al., ICLR 2023), SHAP (Lundberg & Lee, NeurIPS 2017), Qwen3 technical report,
CodeCarbon, the NetsLab-5GORAN-IDD dataset paper (from the exercise brief).

---

## 3. How each of our findings relates to prior work (honest positioning)

### 3.1 Efficiency of compact tool outputs (H2): robust, but expected
Shorter tool outputs mean fewer tokens, so less time and energy; this is expected, not a
discovery. What we add: measured paired effects with energy, across 5 runs and 2 model sizes
(1.7B: tokens -31%, latency -19%, energy -33% in run 3; same direction in 5/5 runs; 4B cheaper
in 3/3 runs). Present as a careful measurement, not as a novel finding.

### 3.2 Faithfulness cost of compact outputs: model-dependent, not settled
1.7B: compact higher unsupported-claim rate in 5/5 runs, but per case not significant
(p = 0.33). 4B: compact lower in 3/3 runs. No prior work found that predicts either direction
for this specific manipulation. Present as "model-dependent; human audit (QA-4B) pending".

### 3.3 The agent rarely corrects the detector (H1): replication in a new domain
Consistent with R6 (agents adopt wrong tool outputs) and R7 (agent agrees with a learned
classifier tool ~98% of the time, partly Qwen-specific). Our data: run 3 compact corrected 0 of
11 detector errors; across runs 3-7, 3 of 55.
What is new about ours: (a) network intrusion detection; (b) the tool errors are the detector's
real errors, not artificial corruptions; (c) small local model on a laptop.
**Important limit:** we cannot separate blind deference from reasonable deference. The detector
is the agent's strongest evidence, and the other tools (features, SHAP) come from the same
features the detector used, so the agent may have no independent information to correct it.
R7 handles this with a tool-free baseline; we do not have one. Say this in the limitations.

### 3.4 Run-to-run variability: confirms prior work
Consistent with R8 (variance persists at temperature 0 in agent evaluations) and with the
general mechanism in R9/R10. Our data: no investigation identical across 5 runs; run 3 alone
favoured compact on accuracy, run 4 favoured verbose. Our CPU test (labels identical in 3/5,
tokens never identical) rejects "only GPU nondeterminism"; R10 says the effect is not
GPU-specific anyway. Cause in our single-user setup is **not identified**; candidates are
prompt-cache reuse changing processing shapes and multithreaded reductions (R13 pointer).

### 3.5 Honesty enforced by the harness, not the model (H3): consistent with R5
In the tool-failure experiment, only 4/30 first answers from 1.7B already said "insufficient
evidence"; the harness needed 28 rejections to get honest final answers (30/30). 4B: 4/10 first
answers already honest. Consistent with R5: external feedback, not intrinsic self-correction,
produced the correct behaviour.

---

## 4. Revised contribution statements for the report

Use "we measured / we found", not "first" or "novel", unless a fuller search supports it.

1. A local, open, evidence-traceable NIDS investigation agent with a deterministic per-claim
   validator, evaluated with pre-registered hypotheses and a blind human audit.
2. A paired, repeated (5-run) measurement showing compact tool outputs reliably cut tokens,
   latency and energy, while their effect on unsupported claims depends on model size.
3. Evidence from a security setting that matches recent findings on agents deferring to tool
   outputs (R6, R7): the agent almost never corrects the detector's real errors.
4. Evidence that in our harness, honest abstention under tool failure came from external
   enforcement, matching R5.

## 5. Checks still to do before the report is final
- Re-check eX-NIDS (R3) and R7 for a published version just before submission.
- Confirm NeurIPS 2026 workshop proceedings citation format for R6.
- Add the standard references listed under the table, verifying each against its source.
- Do not cite R13 in the report.
