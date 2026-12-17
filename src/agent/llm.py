"""
LLM backends.

OllamaChat: local Ollama server (http://localhost:11434), native /api/chat with tool calling. Records prompt and
completion tokens and durations reported by the server for every call.

ScriptedPolicy: a fixed, non-LLM policy (inspect -> detect -> explain -> retrieve -> submit). Used to test the
harness without a model, and as a detector-only reference in the evaluation (its decision is the detector's).
"""
import json
import re
import time
import urllib.error
import urllib.request


class LLMError(Exception):
    pass


class OllamaChat:
    def __init__(self, cfg):
        self.url = cfg.get("endpoint", "http://localhost:11434").rstrip("/") + "/api/chat"
        self.model = cfg["model"]
        self.think = cfg.get("think", False)
        self.options = {"temperature": cfg.get("temperature", 0.0), "seed": cfg.get("seed", 42),
                        "num_ctx": cfg.get("num_ctx", 8192), "num_predict": cfg.get("max_tokens_per_call", 1024)}
        if cfg.get("num_gpu") is not None:          # 0 = CPU only; omitted = Ollama decides the GPU offload
            self.options["num_gpu"] = cfg["num_gpu"]
        if cfg.get("num_thread") is not None:
            self.options["num_thread"] = cfg["num_thread"]
        self.timeout = cfg.get("llm_timeout_s", 300)

    def chat(self, messages, tools, fmt=None):
        body = {"model": self.model, "messages": messages, "stream": False,
                "think": self.think, "options": self.options, "keep_alive": "30m"}
        if self.think is None:                    # "think": null in the config = do not send the parameter at all
            del body["think"]                     # (for models without a thinking mode, e.g. ministral-3)
        if tools:
            body["tools"] = tools
        if fmt is not None:                       # JSON schema enforced by constrained decoding
            body["format"] = fmt
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                d = json.loads(r.read())
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise LLMError(f"Ollama request failed: {e}") from e
        msg = d.get("message", {})
        calls = []
        for tc in msg.get("tool_calls") or []:
            f = tc.get("function", {})
            args = f.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"_unparsed": args}
            calls.append({"name": f.get("name"), "arguments": args})
        return {"content": msg.get("content", "") or "", "tool_calls": calls,
                "thinking": msg.get("thinking", ""),
                "prompt_tokens": d.get("prompt_eval_count", 0), "completion_tokens": d.get("eval_count", 0),
                "server_total_ms": round(d.get("total_duration", 0) / 1e6, 1),
                "load_ms": round(d.get("load_duration", 0) / 1e6, 1),
                "prompt_eval_ms": round(d.get("prompt_eval_duration", 0) / 1e6, 1),
                "eval_ms": round(d.get("eval_duration", 0) / 1e6, 1),
                "wall_ms": round((time.time() - t0) * 1000, 1), "model": d.get("model", self.model),
                "raw_message": msg}

    def info(self):
        try:
            req = urllib.request.Request(self.url.replace("/api/chat", "/api/show"),
                                         data=json.dumps({"model": self.model}).encode(),
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.loads(r.read())
            det = d.get("details", {})
            with urllib.request.urlopen(self.url.replace("/api/chat", "/api/version"), timeout=10) as r:
                ver = json.loads(r.read()).get("version")
            digest = None
            with urllib.request.urlopen(self.url.replace("/api/chat", "/api/tags"), timeout=10) as r:
                for m in json.loads(r.read()).get("models", []):
                    if m.get("name") == self.model or m.get("model") == self.model:
                        digest = m.get("digest")
            return {"model": self.model, "family": det.get("family"), "parameter_size": det.get("parameter_size"),
                    "quantization": det.get("quantization_level"), "format": det.get("format"),
                    "model_digest": digest, "model_id_short": (digest or "")[:12],
                    "gguf_file_type": d.get("model_info", {}).get("general.file_type"), "ollama_version": ver,
                    "license_head": (d.get("license") or "")[:80]}
        except Exception as e:  # noqa: BLE001 - metadata is best effort
            return {"model": self.model, "error": str(e)}


def ollama_placement(base_url, model):
    """Where the loaded model runs (from /api/ps): total size and the part in GPU memory."""
    try:
        with urllib.request.urlopen(base_url.rstrip("/") + "/api/ps", timeout=10) as r:
            for m in json.loads(r.read()).get("models", []):
                if m.get("name") == model or m.get("model") == model:
                    size, vram = m.get("size", 0), m.get("size_vram", 0)
                    return {"size_mb": round(size / 1e6), "size_vram_mb": round(vram / 1e6),
                            "gpu_share": round(vram / size, 3) if size else None,
                            "context_length": m.get("context_length")}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}
    return {"error": "model not loaded"}


class OpenAICompatChat:
    """OpenAI-compatible /v1/chat/completions (llama.cpp llama-server, or another open-model server).
    Converts the harness's Ollama-style messages (tool results carry tool_name) to OpenAI style (tool_call_id)."""

    def __init__(self, cfg):
        self.url = cfg.get("endpoint", "http://127.0.0.1:8080").rstrip("/") + "/v1/chat/completions"
        self.model = cfg["model"]
        self.cfg = cfg
        self.timeout = cfg.get("llm_timeout_s", 300)

    def _convert(self, messages):
        out, pending = [], []
        for m in messages:
            if m["role"] == "assistant" and m.get("tool_calls"):
                tcs = []
                for tc in m["tool_calls"]:
                    f = tc.get("function", tc)
                    cid = tc.get("id") or f"call_{len(out)}_{len(tcs)}"
                    args = f.get("arguments", {})
                    tcs.append({"id": cid, "type": "function", "function": {
                        "name": f.get("name"), "arguments": args if isinstance(args, str) else json.dumps(args)}})
                pending = [t["id"] for t in tcs]
                out.append({"role": "assistant", "content": m.get("content") or "", "tool_calls": tcs})
            elif m["role"] == "tool":
                cid = pending.pop(0) if pending else "call_orphan"
                out.append({"role": "tool", "tool_call_id": cid, "content": m["content"]})
            else:
                out.append({"role": m["role"], "content": m["content"]})
        return out

    def chat(self, messages, tools, fmt=None):
        body = {"model": self.model, "messages": self._convert(messages),
                "temperature": self.cfg.get("temperature", 0.0), "seed": self.cfg.get("seed", 42),
                "max_tokens": self.cfg.get("max_tokens_per_call", 1024),
                "chat_template_kwargs": {"enable_thinking": bool(self.cfg.get("think", False))}}
        if tools:
            body["tools"] = tools
        if fmt is not None:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "assessment", "schema": fmt}}
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        t0 = time.time()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                d = json.loads(r.read())
        except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
            raise LLMError(f"OpenAI-compatible request failed: {e}") from e
        msg = d["choices"][0]["message"]
        calls = []
        for tc in msg.get("tool_calls") or []:
            args = tc["function"].get("arguments", "{}")
            try:
                args = json.loads(args) if isinstance(args, str) else args
            except json.JSONDecodeError:
                args = {"_unparsed": args}
            calls.append({"name": tc["function"]["name"], "arguments": args})
        u = d.get("usage", {})
        return {"content": msg.get("content") or "", "tool_calls": calls, "thinking": msg.get("reasoning_content", ""),
                "prompt_tokens": u.get("prompt_tokens", 0), "completion_tokens": u.get("completion_tokens", 0),
                "server_total_ms": round(d.get("timings", {}).get("prompt_ms", 0) + d.get("timings", {}).get("predicted_ms", 0), 1),
                "wall_ms": round((time.time() - t0) * 1000, 1), "model": d.get("model", self.model),
                "raw_message": {"role": "assistant", "content": msg.get("content") or "",
                                "tool_calls": msg.get("tool_calls") or []}}

    def info(self):
        try:
            with urllib.request.urlopen(self.url.replace("/v1/chat/completions", "/props"), timeout=10) as r:
                d = json.loads(r.read())
            return {"model": self.model, "runtime": "llama.cpp server " + str(d.get("build_info", "")),
                    "model_path": d.get("model_path"), "n_ctx": d.get("default_generation_settings", {}).get("n_ctx")}
        except Exception as e:  # noqa: BLE001
            return {"model": self.model, "runtime": "openai-compatible", "error": str(e)}


class ScriptedPolicy:
    """Deterministic non-LLM policy (detector-only reference). Fixed tool order; decision = detector prediction."""

    QUERY = {"benign": "normal connection established and terminated SF", "flood": "flood denial of service",
             "probe": "port scan network service discovery", "bruteforce": "brute force password guessing",
             "web": "web application attack http"}

    def __init__(self, cfg):
        self.model = "scripted-policy"

    def info(self):
        return {"model": "scripted-policy", "note": "no LLM; fixed tool order; decision = detector prediction"}

    def chat(self, messages, tools, fmt=None):
        everything = "\n".join(m.get("content") or "" for m in messages)
        case = re.search(r"\b(C\d{6})\b", everything).group(1)
        tool_texts = [m["content"] for m in messages if m["role"] == "tool"]
        alltext = everything if fmt is not None else "\n".join(tool_texts)
        m = re.search(r"(E\d{2}\.prediction): detector \S+ predicts (\w+) with score ([0-9.]+)", alltext)
        if fmt is not None:
            pred_id, pred, sc = m.group(1), m.group(2), m.group(3)
            pas = re.findall(r"^(E\d{2}\.[A-Z][^:]*#p\d+):", alltext, re.M)
            rec = re.search(r"^(E\d{2}\.record):", alltext, re.M).group(1)
            a = {"decision": "benign" if pred == "benign" else "attack",
                 "suspected_class": "none" if pred == "benign" else pred,
                 "severity": "none" if pred == "benign" else "medium",
                 "key_findings": [{"statement": f"The detector predicted {pred} with score {sc}.", "evidence_ids": [pred_id]},
                                  {"statement": "The traffic record was inspected.", "evidence_ids": [rec]}],
                 "security_interpretation": [{"statement": "Knowledge retrieved for the predicted class.",
                                              "evidence_ids": pas[:1]}],
                 "alternative_explanations": ["Not assessed by the scripted policy."],
                 "uncertainty": "Decision equals the detector output; no reasoning over the evidence.",
                 "limitations": ["Scripted policy."],
                 "recommended_response": "Human review." if pred != "benign" else "No action."}
            return self._msg(json.dumps(a), [])
        plan = [("inspect_traffic", {"case_id": case}), ("run_intrusion_detector", {"case_id": case}),
                ("explain_prediction", {"case_id": case})]
        n = len(tool_texts)
        if n < 3:
            return self._msg("", [plan[n]])
        if n == 3:
            return self._msg("", [("retrieve_security_knowledge", {"case_id": case, "topic": m.group(2) if m.group(2) != "benign" else "connection_state", "top_k": 2})])
        return self._msg("Evidence complete.", [])

    @staticmethod
    def _msg(content, calls):
        tcs = [{"name": n, "arguments": a} for n, a in calls]
        return {"content": content, "tool_calls": tcs, "prompt_tokens": 0, "completion_tokens": 0,
                "server_total_ms": 0, "wall_ms": 0, "model": "scripted-policy",
                "raw_message": {"role": "assistant", "content": content,
                                "tool_calls": [{"function": {"name": n, "arguments": a}} for n, a in calls]}}
