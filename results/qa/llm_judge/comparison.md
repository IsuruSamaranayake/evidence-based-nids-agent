# QA-4 three-way comparison: validator vs human vs local LLM judges

32 claims; human labels {'P': 9, 'S': 6, 'U': 17} (reference).

| Judge | 3-class agreement | 3-class kappa | Strict agreement / kappa | Lenient agreement / kappa |
|---|---|---|---|---|
| Rule-based validator | - | - | 0.406 / -0.063 | 0.5 / 0.012 |
| ministral-3_3b_run1 | 0.438 | 0.119 | 0.75 / -0.103 | 0.688 / 0.387 |
| ministral-3_3b_run2 | 0.438 | 0.119 | 0.75 / -0.103 | 0.688 / 0.387 |
| qwen3_4b_run1 | 0.562 | 0.317 | 0.688 / 0.375 | 0.719 / 0.438 |
| qwen3_4b_run2 | 0.562 | 0.317 | 0.688 / 0.375 | 0.719 / 0.438 |

Run-to-run consistency: {"ministral-3:3b": {"run1_vs_run2_exact": 1.0}, "qwen3:4b": {"run1_vs_run2_exact": 1.0}}