"""Let a caller pick the models for ONE scan by name (the pickers in the web UI, or "judge" / "classifier" in POST /scan).

What can be picked:
  * the models in [classifier] and [judge]: the defaults
  * every model installed in Ollama, if the default judge is an Ollama one (same settings, other model)
  * anything listed under [[judges]] / [[classifiers]] in the config: a "name" plus that backend's normal settings
  * "none": scan without that model

A name that is not on the list is refused, so a request can never make the server download or call something new.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import urllib.request
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from .plugins import ConfigError, create_classifier, create_judge

NONE = "none"
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "host.docker.internal", "ollama"}


def label(section: Dict[str, Any]) -> str:
    """The name shown for a config section, e.g. "qwen3:4b"."""
    return str(section.get("name") or section.get("model") or section.get("model_id") or section.get("target")
               or section.get("url") or section.get("type", NONE))


def _leaves_machine(section: Dict[str, Any]) -> bool:
    """True if scanned text is sent to another computer. Unknown hosts count as another computer."""
    if section.get("type") == "openai":
        url = section.get("base_url", "https://api.openai.com/v1")
    elif section.get("type") == "ollama":
        url = _ollama_url(section)
    else:
        url = section.get("url", "") if section.get("type") == "http" else ""
    return bool(url) and urlsplit(url).hostname not in LOCAL_HOSTS


def _ollama_url(section: Dict[str, Any]) -> str:
    url = section.get("url") or os.environ.get("OLLAMA_URL") or "http://localhost:11434"
    return url.rstrip("/").removesuffix("/api/chat").rstrip("/")


class ModelChoices:
    def __init__(self, detector, config: Dict[str, Any]):
        self.detector = detector
        self.default = {"judge": config.get("judge", {"type": NONE}), "classifier": config.get("classifier", {"type": NONE})}
        self.extra = {"judge": config.get("judges", []), "classifier": config.get("classifiers", [])}
        self._loaded: Dict[str, tuple] = {}     # one extra model per kind stays loaded: (name, model)
        self._in_ollama: Optional[tuple] = None  # (url, model) used last, so a switch can free its memory

    # ---------------------------------------------------------------- what is on offer
    def _installed(self) -> List[Dict[str, Any]]:
        """Judge sections for the models installed in Ollama. Empty if Ollama is not used or does not answer."""
        base = self.default["judge"]
        if base.get("type") != "ollama":
            return []
        try:
            with urllib.request.urlopen(_ollama_url(base) + "/api/tags", timeout=3) as resp:
                models = json.load(resp).get("models", [])
        except (OSError, ValueError):
            return []
        out = []
        for m in models:
            name, family = str(m.get("name", "")), str((m.get("details") or {}).get("family", ""))
            if not name or "embed" in name or "bert" in family:   # embedding models cannot judge
                continue
            # Ollama can also list models that run on its own servers.
            out.append({**base, "model": name, "_cloud": bool(m.get("remote_host")) or name.endswith("cloud")})
        return out

    def _options(self, kind: str) -> Dict[str, Dict[str, Any]]:
        """name -> config section, default first. The default wins if a name appears twice."""
        options = {label(self.default[kind]): self.default[kind]}
        for section in list(self.extra[kind]) + (self._installed() if kind == "judge" else []):
            options.setdefault(label(section), section)
        options.setdefault(NONE, {"type": NONE})
        return options

    def listing(self) -> Dict[str, Any]:
        """For GET /api/models. Names only: no URLs, no settings, no keys."""
        out: Dict[str, Any] = {}
        for kind in ("judge", "classifier"):
            out[kind] = {"default": label(self.default[kind]),
                         "options": [{"name": n, "leaves_machine": bool(s.get("_cloud")) or _leaves_machine(s)}
                                     for n, s in self._options(kind).items()]}
        return out

    # ---------------------------------------------------------------- using a choice
    def detector_for(self, judge: Optional[str] = None, classifier: Optional[str] = None):
        """The detector to use for one scan. None or the default name = the normal detector. Call it under the scan lock."""
        picked = {"judge": judge or label(self.default["judge"]), "classifier": classifier or label(self.default["classifier"])}
        changed = {k: n for k, n in picked.items() if n != label(self.default[k])}
        sections = {k: self._section(k, n) if k in changed else self.default[k] for k, n in picked.items()}
        if changed and all(s.get("type") == NONE for s in sections.values()):
            raise ConfigError("pick at least one model")
        if not changed:
            self._free_ollama(sections["judge"])
            return self.detector
        det = copy.copy(self.detector)      # same rules, thresholds, counters and timings
        for kind in changed:
            setattr(det, kind, self._load(kind, picked[kind], sections[kind]))
        self._free_ollama(sections["judge"])
        det.versions = {k: NONE if s.get("type") == NONE else f"{s['type']}:{picked[k]}" for k, s in sections.items()}
        # Logged, but not offered for labeling: threshold suggestions must come from one pair of models, not a mix.
        det.for_labeling = False
        return det

    def _section(self, kind: str, name: str) -> Dict[str, Any]:
        options = self._options(kind)
        if name not in options:
            raise ConfigError(f"unknown {kind} {name!r}. Available: {sorted(options)}")
        return options[name]

    def _load(self, kind: str, name: str, section: Dict[str, Any]):
        if section.get("type") == NONE:
            return None
        if self._loaded.get(kind, (None,))[0] != name:
            self._loaded.pop(kind, None)    # free the previous one first: classifiers can take over 1 GB
            settings = {k: v for k, v in section.items() if k not in ("name", "_cloud")}
            from .config import Timed
            model = (create_judge if kind == "judge" else create_classifier)(settings)
            self._loaded[kind] = (name, Timed(model, self.detector.timings[kind]))
        return self._loaded[kind][1]

    def _free_ollama(self, section: Dict[str, Any]) -> None:
        """When the judge changes, ask Ollama to unload the previous model: two at once may not fit in memory."""
        now = (_ollama_url(section), section["model"]) if section.get("type") == "ollama" else None
        before, self._in_ollama = self._in_ollama, now or self._in_ollama
        if now and before and before != now:
            req = urllib.request.Request(before[0] + "/api/generate", json.dumps({"model": before[1], "keep_alive": 0}).encode(),
                                         {"Content-Type": "application/json"})
            try:
                urllib.request.urlopen(req, timeout=10).close()
            except OSError as exc:          # best effort: the scan still runs
                print(f"menwei: could not unload {before[1]}: {exc!r}", file=sys.stderr)
