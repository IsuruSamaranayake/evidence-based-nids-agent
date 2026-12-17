# Set D for Qwen3-4B (plan, written 16 Dec 2026 00:50, before the run)

Completes the cross-model table on typical traffic. Same cases (`configs/eval_cases_setD_typical.json`, seed 45),
same frozen v11 harness, `configs/agent_qwen3_4b_compact.json` (unchanged), label `setD`, 3 runs. Measures and reading
as in `notes/part4_setD_plan.md`; analysed with `src/analyze_setD.py` (model added). Runs after the Qwen3-0.6B size test
in the overnight chain (`start_overnight_chain.cmd`). If the chain is stopped early, finished runs are reported and the
rest stated as not run.
