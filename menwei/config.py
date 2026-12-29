"""Load a TOML/JSON config and build a ready-to-use Detector from it.

    [detector]   low, high, judge_mode, about_ai, ...    thresholds, routing, what the judge knows
    [classifier] type = "hf" | "http" | "python" | "none"  + that backend's settings
    [judge]      type = "ollama" | "openai" | "python" | "none" + that backend's settings
    [server]     host, port, max_body_bytes             used by `menwei serve`
    [store]      path, store_content, sample_rate, seed optional SQLite log for online learning
    [gate]       policy_file                            rules for the AI's actions, edited in the Actions tab (policy.py)
    [[judges]], [[classifiers]]   "name" + a backend's settings   extra models the UI and API can pick (choices.py)

String values may use ${VAR} or ${VAR:-default}, so one file works on a laptop and in Docker.
Unknown sections and keys are errors: a typo must not silently fall back to a default.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Union

from .choices import ModelChoices
from .detect import Detector
from .phrases import Phrases
from .policy import Policy
from .plugins import CLASSIFIERS, JUDGES, ConfigError, create_classifier, create_judge

SECTIONS = {"detector", "classifier", "judge", "server", "store", "gate", "judges", "classifiers"}
DETECTOR_KEYS = {"low", "high", "judge_mode", "span_budget", "part_bytes", "max_judge_calls", "link_sentences", "about_ai", "thresholds_file", "phrases_file"}
SERVER_KEYS = {"host", "port", "max_body_bytes", "ui_token_env", "local_ui", "allowed_hosts"}
STORE_KEYS = {"path", "store_content", "sample_rate", "seed"}
GATE_KEYS = {"policy_file"}

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def expand_env(value: Any) -> Any:
    """Replace ${VAR} / ${VAR:-default} in every string of a nested config value.

    A variable that is unset and has no default is an error (not an empty string) so a missing
    OLLAMA_URL or API-key name is caught at startup.
    """
    if isinstance(value, str):
        def sub(match: "re.Match") -> str:
            name, default = match.group(1), match.group(2)
            got = os.environ.get(name)
            if got is not None:
                return got
            if default is not None:
                return default
            raise ConfigError(f"environment variable {name} is not set (use ${{{name}:-default}} to give it a default)")
        return _ENV.sub(sub, value)
    if isinstance(value, dict):
        return {k: expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [expand_env(v) for v in value]
    return value


def load_config(source: Union[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Read a .toml or .json file (or take a dict), expand environment variables, validate the layout."""
    if isinstance(source, dict):
        raw = source
    else:
        path = os.path.expanduser(source)
        if not os.path.isfile(path):
            raise ConfigError(f"config file not found: {path}")
        with open(path, "rb") as fh:
            data = fh.read()
        if path.endswith(".json"):
            raw = json.loads(data)
        else:
            try:
                import tomllib
            except ImportError:  # Python < 3.11
                try:
                    import tomli as tomllib  # type: ignore
                except ImportError as exc:
                    raise ConfigError("reading TOML needs Python 3.11+ (or `pip install tomli`); or use a .json config") from exc
            try:
                raw = tomllib.loads(data.decode("utf-8"))
            except tomllib.TOMLDecodeError as exc:
                raise ConfigError(f"{path} is not valid TOML: {exc}") from exc
    cfg = expand_env(raw)
    unknown = set(cfg) - SECTIONS
    if unknown:
        raise ConfigError(f"unknown config section(s) {sorted(unknown)}; allowed: {sorted(SECTIONS)}")
    for section, allowed in (("detector", DETECTOR_KEYS), ("server", SERVER_KEYS), ("store", STORE_KEYS), ("gate", GATE_KEYS)):
        extra = set(cfg.get(section, {})) - allowed
        if extra:
            raise ConfigError(f"[{section}] unknown key(s) {sorted(extra)}; allowed: {sorted(allowed)}")
    for section, registry in (("judges", JUDGES), ("classifiers", CLASSIFIERS)):
        entries = cfg.get(section, [])
        if not isinstance(entries, list) or not all(isinstance(e, dict) and e.get("name") and e.get("type") in registry for e in entries):
            raise ConfigError(f"each [[{section}]] entry needs a 'name' and a 'type' from {sorted(registry)}")
    return cfg


class Timed:
    """Wrap a model callable and record how long each call takes (milliseconds) in a shared list."""

    def __init__(self, fn: Callable, log: List[float]):
        self._fn, self._log = fn, log
        for attr in ("model", "model_id", "device", "max_input_bytes"):
            if hasattr(fn, attr):
                setattr(self, attr, getattr(fn, attr))

    def __call__(self, *args, **kwargs):
        t0 = time.perf_counter()
        try:
            return self._fn(*args, **kwargs)
        finally:
            self._log.append((time.perf_counter() - t0) * 1000)


def build_detector(source: Union[str, Dict[str, Any]]) -> Detector:
    """Config -> Detector. Models are loaded here, so this can take a while on first use.

    Extra attributes on the result: `.timings` ({"classifier": [ms...], "judge": [ms...]}),
    `.config` (the validated config) and `.lock` (hold it around scans when sharing across threads).
    """
    cfg = load_config(source)
    timings: Dict[str, List[float]] = {"classifier": [], "judge": []}

    classifier = create_classifier(cfg.get("classifier", {"type": "none"}))
    judge = create_judge(cfg.get("judge", {"type": "none"}))
    if classifier is not None:
        classifier = Timed(classifier, timings["classifier"])
    if judge is not None:
        judge = Timed(judge, timings["judge"])

    store = None
    if "store" in cfg:
        from .store import Store
        scfg = cfg["store"]
        if "path" not in scfg:
            raise ConfigError("[store] needs a 'path' (use [store] only when you want scans logged)")
        store = Store(scfg["path"], store_content=scfg.get("store_content", "sampled"),
                      sample_rates=scfg.get("sample_rate"), seed=scfg.get("seed"))

    versions = {"classifier": _describe(cfg.get("classifier", {})), "judge": _describe(cfg.get("judge", {}))}
    try:
        dcfg = dict(cfg.get("detector", {}))
        tfile = dcfg.pop("thresholds_file", None)
        detector = Detector(classifier, judge, store=store, versions=versions, phrases=Phrases(dcfg.pop("phrases_file", None)), **dcfg)
        if tfile:
            # Precedence: pinned by the user > applied suggestion > this config's low/high.
            from .calibrate import ThresholdManager
            detector.thresholds = ThresholdManager(tfile, defaults=(detector.low, detector.high))
            detector.thresholds.attach(detector)
    except ValueError as exc:  # e.g. low > high, bad judge_mode
        raise ConfigError(f"[detector] {exc}") from exc
    detector.timings = timings          # type: ignore[attr-defined]
    detector.config = cfg               # type: ignore[attr-defined]
    detector.lock = threading.Lock()    # type: ignore[attr-defined]
    try:
        detector.policy = Policy(cfg.get("gate", {}).get("policy_file"))  # type: ignore[attr-defined]
    except (ValueError, OSError) as exc:
        raise ConfigError(f"[gate] policy_file: {exc}") from exc
    detector.choices = ModelChoices(detector, cfg)  # type: ignore[attr-defined]
    return detector


def _describe(section: Dict[str, Any]) -> str:
    """Short label such as 'ollama:qwen3:4b' for logs and stored scans (never includes secrets: keys live in env vars)."""
    kind = section.get("type", "none")
    name = section.get("model") or section.get("model_id") or section.get("target") or section.get("url") or ""
    return f"{kind}:{name}" if name else kind
