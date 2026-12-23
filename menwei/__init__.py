"""Menwei MVP: prompt-injection detection with swappable models, a pluggable action gate, and a learning-data store."""
from .calibrate import CalibrationMonitor, ThresholdManager, calibrate, collect_records
from .config import build_detector, load_config
from .detect import SEVERITY, Detector, detect
from .gate import Context, Decision, Gate, ToolCall, default_gate, rule_type
from .plugins import ConfigError, register_classifier, register_judge
from .store import Store

__version__ = "0.4.0"
__all__ = ["calibrate", "collect_records", "ThresholdManager", "CalibrationMonitor", "Detector", "detect", "SEVERITY", "Gate", "ToolCall", "Context", "Decision",
           "default_gate", "rule_type", "Store", "build_detector", "load_config",
           "register_classifier", "register_judge", "ConfigError"]
