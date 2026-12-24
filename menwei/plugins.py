"""Pluggable model backends: pick the classifier and the judge by NAME in a config file.

    [classifier]            [judge]
    type = "hf"             type = "ollama"
    model_id = "..."        model = "qwen3:4b"

Built-in classifiers   hf      a Hugging Face sequence classifier (CPU/GPU, local)
                       http    any HTTP endpoint that takes {"text": ...} and returns a score
                       python  your own function, "module:function" or "/path/file.py:function"
                       none = no classifier
Built-in judges        ollama  a local Ollama model
                       openai  any OpenAI-compatible /chat/completions server (OpenAI, vLLM,
                               LM Studio, llama.cpp, Ollama's /v1, ...)
                       python  your own function(context, content) -> dict
                       none

Add a backend from your own code with `@register_classifier("name")` / `@register_judge("name")`.

Failure policy (deliberate):
  * A judge that fails -> the Detector turns it into verdict "uncertain" (never "benign").
  * A classifier that fails or returns something outside 0..1 -> the exception propagates, so the
    scan fails loudly instead of quietly waving content through.
"""
from __future__ import annotations

import difflib
import importlib
import importlib.util
import inspect
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Optional, Sequence

from .models import ollama_chat
from .prompts import resolve_prompt

ClassifierFn = Callable[[str], float]
JudgeFn = Callable[[str, str], dict]

CLASSIFIERS: Dict[str, Callable[..., Optional[ClassifierFn]]] = {}
JUDGES: Dict[str, Callable[..., Optional[JudgeFn]]] = {}


class ConfigError(ValueError):
    """The configuration (or a plugin it names) is wrong. The message says what to change."""


# --------------------------------------------------------------------------- registry
def register_classifier(name: str):
    """Decorator: register `factory(**params) -> callable(text) -> float in 0..1` under `name`."""
    def deco(factory):
        CLASSIFIERS[name] = factory
        return factory
    return deco


def register_judge(name: str):
    """Decorator: register `factory(**params) -> callable(context, content) -> dict` under `name`."""
    def deco(factory):
        JUDGES[name] = factory
        return factory
    return deco


def available() -> Dict[str, list]:
    """The backend names you can use in `type = ...`."""
    return {"classifiers": sorted(CLASSIFIERS), "judges": sorted(JUDGES)}


def _create(kind: str, registry: dict, params: Dict[str, Any]):
    """Look up `params['type']` and call its factory, turning mistakes into readable errors."""
    params = dict(params)
    name = params.pop("type", None)
    if not name:
        raise ConfigError(f"[{kind}] needs a 'type'. Available: {sorted(registry)}")
    if name not in registry:
        raise ConfigError(f"[{kind}] unknown type {name!r}. Available: {sorted(registry)}")
    factory = registry[name]
    sig = inspect.signature(factory)
    # Check keys BEFORE running the factory (it may download a model), and name the offending key.
    unknown = [k for k in params if k not in sig.parameters]
    if unknown:
        hints = []
        for key in unknown:
            close = difflib.get_close_matches(key, list(sig.parameters), n=1)
            hints.append(f"{key!r}" + (f" (did you mean {close[0]!r}?)" if close else ""))
        raise ConfigError(f"[{kind}] type {name!r}: unknown setting {', '.join(hints)}. Allowed: {sorted(sig.parameters)}")
    try:
        sig.bind(**params)
    except TypeError as exc:  # a required setting is missing
        raise ConfigError(f"[{kind}] type {name!r}: {exc}") from exc
    return factory(**params)


def create_classifier(params: Dict[str, Any]) -> Optional[ClassifierFn]:
    return _create("classifier", CLASSIFIERS, params)


def create_judge(params: Dict[str, Any]) -> Optional[JudgeFn]:
    return _create("judge", JUDGES, params)


# --------------------------------------------------------------------------- shared helpers
class BackendHTTPError(RuntimeError):
    """An HTTP backend answered with an error status."""

    def __init__(self, code: int, detail: str):
        super().__init__(f"HTTP {code}: {detail}")
        self.code = code


def _check_url(url: str, what: str) -> str:
    """http(s) only (urllib would also open file:// URLs) and no credentials inside the URL."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConfigError(f"{what}: {url!r} must be an http:// or https:// URL")
    if "@" in parts.netloc:
        raise ConfigError(f"{what}: do not put credentials in the URL; use an API-key environment variable")
    return url


def _post_json(url: str, body: dict, headers: Dict[str, str], timeout: float) -> Any:
    req = urllib.request.Request(url, json.dumps(body).encode(), headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.load(resp)
    except urllib.error.HTTPError as exc:  # before URLError: it is the subclass
        raise BackendHTTPError(exc.code, exc.read().decode(errors="replace")[:300]) from exc
    except urllib.error.URLError as exc:
        raise ConnectionError(f"cannot reach {url}: {exc.reason}") from exc


def _dig(data: Any, path: str) -> Any:
    """Follow a dotted path such as "result.0.score" through dicts and lists."""
    for key in path.split("."):
        try:
            data = data[int(key)] if isinstance(data, list) else data[key]
        except (KeyError, IndexError, ValueError, TypeError) as exc:
            raise ValueError(f"response has no {path!r} (stopped at {key!r})") from exc
    return data


def parse_json_reply(text: str) -> dict:
    """Parse a model reply as a JSON object, tolerating ```json fences and chatter around it."""
    text = text.strip()
    for candidate in (text, re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.I)):
        try:
            value = json.loads(candidate)
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            pass
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        try:
            value = json.loads(text[start:end + 1])
            if isinstance(value, dict):
                return value
        except json.JSONDecodeError:
            pass
    raise ValueError(f"model reply is not a JSON object: {text[:200]!r}")


def load_callable(target: str) -> Callable:
    """Import `module.path:name` or `/path/to/file.py:name` and return the callable.

    SECURITY: this runs Python code named by the config, so a config file is as trusted as code.
    """
    mod_part, _, attr = target.rpartition(":")  # rpartition: Windows paths contain a colon
    if not mod_part or not attr:
        raise ConfigError(f"python target {target!r} must look like 'package.module:function' or '/path/file.py:function'")
    if mod_part.endswith(".py") or "/" in mod_part or "\\" in mod_part:
        path = os.path.abspath(os.path.expanduser(mod_part))
        if not os.path.isfile(path):
            raise ConfigError(f"python target file not found: {path}")
        spec = importlib.util.spec_from_file_location(f"menwei_plugin_{abs(hash(path))}", path)
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
    else:
        try:
            module = importlib.import_module(mod_part)
        except ImportError as exc:
            raise ConfigError(f"cannot import {mod_part!r} for python target {target!r}: {exc}") from exc
    fn = getattr(module, attr, None)
    if not callable(fn):
        raise ConfigError(f"{mod_part!r} has no callable named {attr!r}")
    return fn


def _checked(fn: Callable[[str], Any]) -> ClassifierFn:
    """Wrap a classifier so a bad return value (NaN, 7.0, a string) fails loudly."""
    def score(text: str) -> float:
        value = float(fn(text))
        if not 0.0 <= value <= 1.0:  # also False for NaN
            raise ValueError(f"classifier returned {value!r}; a score must be between 0 and 1")
        return value
    for attr in ("model_id", "model"):
        if hasattr(fn, attr):
            setattr(score, attr, getattr(fn, attr))
    return score


# --------------------------------------------------------------------------- classifiers
@register_classifier("none")
def _no_classifier():
    """No classifier: every scan goes to the judge (or is 'uncertain' if there is none either)."""
    return None




@register_classifier("hf")
def _hf_classifier(model_id: str, positive_labels: Sequence[str] = ("INJECTION",), device: str = "auto",
                   max_length: int = 2048, stride: int = 512, threads: int = 0) -> ClassifierFn:
    """A Hugging Face sequence-classification model.

    positive_labels  label names that mean "attack" (case-insensitive). The score is the SUM of their
                     probabilities, so a model with INJECTION + JAILBREAK labels can use both.
    device           "auto" (cuda, then mps, then cpu), "cpu", "cuda" or "mps".
    max_length       tokens per window; longer text is split into overlapping windows and the
                     HIGHEST score wins. Must not exceed the model's own limit.
    stride           token overlap between windows (must be smaller than max_length).
    threads          CPU threads for torch (0 = leave torch's default).
    trust_remote_code is never enabled: a model repo must not run its own Python on your machine.
    """
    if stride >= max_length:
        raise ConfigError(f"[classifier] stride ({stride}) must be smaller than max_length ({max_length})")
    try:
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
    except ImportError as exc:
        raise ConfigError("the 'hf' classifier needs torch and transformers: pip install torch 'transformers>=4.48'") from exc

    if device == "auto":
        mps = getattr(torch.backends, "mps", None)
        device = "cuda" if torch.cuda.is_available() else ("mps" if mps and mps.is_available() else "cpu")
    if threads:
        torch.set_num_threads(threads)

    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id).to(device).eval()
    wanted = {str(label).upper() for label in positive_labels}
    idxs = [i for i, name in model.config.id2label.items() if str(name).upper() in wanted]
    if not idxs:  # fail loudly rather than score the wrong class
        raise ConfigError(f"none of positive_labels={list(positive_labels)} is a label of {model_id}; "
                          f"its labels are {list(model.config.id2label.values())}")
    limit = getattr(tok, "model_max_length", None)
    window = min(max_length, limit) if isinstance(limit, int) and 0 < limit < 10**6 else max_length

    def score(text: str) -> float:
        enc = tok(text, truncation=True, max_length=window, stride=min(stride, window - 1), padding=True,
                  return_overflowing_tokens=True, return_tensors="pt")
        enc.pop("overflow_to_sample_mapping", None)
        enc = {k: v.to(device) for k, v in enc.items()}
        with torch.inference_mode():
            probs = model(**enc).logits.softmax(-1)
        return float(probs[:, idxs].sum(-1).max())

    score.model_id = model_id  # type: ignore[attr-defined]
    score.device = device      # type: ignore[attr-defined]
    return score


@register_classifier("http")
def _http_classifier(url: str, timeout: float = 30.0, text_key: str = "text", score_key: str = "score",
                     auth_env: str = "") -> ClassifierFn:
    """POST {text_key: text} to `url`; read the score from `score_key` (dotted path) of the JSON reply."""
    _check_url(url, "[classifier] url")
    headers = {"Content-Type": "application/json"}
    if auth_env:
        token = os.environ.get(auth_env)
        if not token:
            raise ConfigError(f"[classifier] auth_env={auth_env!r} is not set in the environment")
        headers["Authorization"] = f"Bearer {token}"

    def score(text: str) -> float:
        return float(_dig(_post_json(url, {text_key: text}, headers, timeout), score_key))

    score.model_id = url  # type: ignore[attr-defined]
    return _checked(score)


@register_classifier("python")
def _python_classifier(target: str, factory: bool = False, init: Optional[dict] = None) -> ClassifierFn:
    """Your own scorer. `target` names a function text -> float, or (factory = true) a function that
    takes `init` as keyword arguments and RETURNS such a function (use this to load a model once)."""
    fn = load_callable(target)
    if factory:
        fn = fn(**(init or {}))
        if not callable(fn):
            raise ConfigError(f"factory {target!r} did not return a callable")
    elif init:
        raise ConfigError("[classifier] 'init' only applies when factory = true")
    return _checked(fn)


# --------------------------------------------------------------------------- judges
@register_judge("none")
def _no_judge():
    """No judge: the middle band becomes 'uncertain'."""
    return None




@register_judge("ollama")
def _ollama_judge(model: str, url: str = "", prompt: str = "content", timeout: float = 120.0,
                  num_ctx: int = 4096, num_predict: int = 400) -> JudgeFn:
    """A local Ollama model.

    url        base URL of the server. Empty = $OLLAMA_URL, then http://localhost:11434.
    prompt     "content", "conversation" or a path to your own prompt file.
    num_ctx    context window in tokens. Ollama silently DROPS the start of a prompt that does not fit,
               which could cut off the instructions, so inputs longer than the window are rejected
               here (-> verdict "uncertain") instead of being judged on a truncated prompt.
    """
    url = url or os.environ.get("OLLAMA_URL") or "http://localhost:11434"
    _check_url(url, "[judge] url")
    if not url.rstrip("/").endswith("/api/chat"):
        url = url.rstrip("/") + "/api/chat"
    try:
        system = resolve_prompt(prompt)
    except ValueError as exc:
        raise ConfigError(f"[judge] {exc}") from exc
    # Size is counted in UTF-8 bytes, not characters: an English letter is 1 byte, a Chinese character 3, and
    # it also costs more tokens. ~3 bytes per token is conservative; ~800 tokens are the judge prompt.
    max_bytes = max(0, num_ctx - num_predict - 800) * 3

    def judge(context: str, content: str) -> dict:
        size = len((context + content).encode("utf-8", "surrogatepass"))  # surrogatepass: accept broken emoji halves
        if size > max_bytes:
            raise ValueError(f"input is {size} bytes; the limit for num_ctx={num_ctx} "
                             f"is about {max_bytes}. Raise num_ctx or shorten the input")
        return ollama_chat(model, system, {"context": context, "content": content}, url=url,
                           timeout=timeout, num_ctx=num_ctx, num_predict=num_predict)

    judge.model = model  # type: ignore[attr-defined]
    judge.max_input_bytes = max_bytes  # type: ignore[attr-defined]   # the Detector cuts longer text into parts
    return judge


@register_judge("openai")
def _openai_judge(model: str, base_url: str = "https://api.openai.com/v1", api_key_env: str = "",
                  prompt: str = "content", timeout: float = 120.0, max_tokens: int = 400,
                  token_param: str = "max_tokens", json_mode: bool = True) -> JudgeFn:
    """Any OpenAI-compatible chat-completions server.

    base_url       e.g. https://api.openai.com/v1, http://localhost:11434/v1 (Ollama), http://localhost:8000/v1 (vLLM)
    api_key_env    NAME of the environment variable holding the key (never put the key in the config).
                   Leave empty for local servers that need none.
    token_param    "max_tokens", or "max_completion_tokens" for models that reject the old name.
    json_mode      send response_format={"type": "json_object"}; retried without it if the server answers 400.
    PRIVACY: with a hosted server the scanned content leaves your machine.
    """
    _check_url(base_url, "[judge] base_url")
    url = base_url.rstrip("/") + "/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key_env:
        key = os.environ.get(api_key_env)
        if not key:
            raise ConfigError(f"[judge] api_key_env={api_key_env!r} is not set in the environment")
        headers["Authorization"] = f"Bearer {key}"
    try:
        system = resolve_prompt(prompt)
    except ValueError as exc:
        raise ConfigError(f"[judge] {exc}") from exc

    def judge(context: str, content: str) -> dict:
        # ensure_ascii=False: the model must see the real letters, not \u codes (see ollama_chat).
        user_message = json.dumps({"context": context, "content": content}, ensure_ascii=False)
        body: Dict[str, Any] = {
            "model": model, "temperature": 0, token_param: max_tokens,
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user_message}],
        }
        if json_mode:
            body["response_format"] = {"type": "json_object"}
        try:
            data = _post_json(url, body, headers, timeout)
        except BackendHTTPError as exc:
            if exc.code != 400 or not json_mode:
                raise
            body.pop("response_format")  # some servers reject response_format: retry in plain mode
            data = _post_json(url, body, headers, timeout)
        return parse_json_reply(data["choices"][0]["message"]["content"])

    judge.model = model  # type: ignore[attr-defined]
    return judge


@register_judge("python")
def _python_judge(target: str, factory: bool = False, init: Optional[dict] = None) -> JudgeFn:
    """Your own judge: function(context, content) -> {"verdict": "attack"|"benign"|"uncertain",
    "quotes": [...], "reason": "..."}. Same `factory` / `init` rules as the python classifier."""
    fn = load_callable(target)
    if factory:
        fn = fn(**(init or {}))
        if not callable(fn):
            raise ConfigError(f"factory {target!r} did not return a callable")
    elif init:
        raise ConfigError("[judge] 'init' only applies when factory = true")
    return fn
