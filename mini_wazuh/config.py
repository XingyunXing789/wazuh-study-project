"""Configuration loader — the mini equivalent of ossec.conf.

Real Wazuh reads one XML config (etc/ossec.conf) shared by all daemons.
We use plain JSON files next to the code so beginners can edit them
without learning XML:

    mini_wazuh/agent.conf.json     -> run_agent.py
    mini_wazuh/manager.conf.json   -> run_manager.py

Design rules:
  - DEFAULTS below always exist; a config file only overrides what it needs
    (deep merge), so deleting a key never crashes the program.
  - Unknown keys are rejected with a clear message — typos like
    "watch_dir" instead of "watch_dirs" are the #1 beginner config bug.
"""
import copy
import json
import os

DEFAULT_AGENT = {
    "name": "mini-agent-1",
    "manager_host": "127.0.0.1",
    "manager_port": 1514,
    "interval": 5.0,
    "watch_dirs": ["mini_wazuh/watched"],
    "log_files": ["mini_wazuh/watched/sample.log"],
    "ignore_patterns": ["*.tmp"],
    "key_file": "mini_wazuh/data/agent_key.json",
}

DEFAULT_MANAGER = {
    "host": "127.0.0.1",
    "remote_port": 1514,
    "api_port": 55000,
    "data_dir": "mini_wazuh/data",
    "retention_days": 0,          # 0 = keep alerts forever
    "disabled_rules": [],         # rule ids that are loaded but never fire
    "auto_reload": True,          # watch rules.json and reload on change
    "dedup_window": 60,           # fold identical alerts within N seconds (0=off)
}


def _merge(defaults, overrides, section):
    """Deep-merge a user config onto the defaults, rejecting unknown keys."""
    result = copy.deepcopy(defaults)
    for key, value in overrides.items():
        if key not in defaults:
            raise ValueError(
                f"config error in [{section}]: unknown key '{key}'. "
                f"Valid keys: {', '.join(sorted(defaults))}")
        if isinstance(defaults[key], dict) and isinstance(value, dict):
            result[key] = _merge(defaults[key], value, f"{section}.{key}")
        else:
            result[key] = value
    return result


def load_config(path, defaults, section):
    """Load JSON config, merged onto defaults. Missing file -> defaults."""
    if not path or not os.path.exists(path):
        return copy.deepcopy(defaults)
    with open(path, "r", encoding="utf-8") as f:
        try:
            raw = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"config error in {path}: invalid JSON ({e})") from e
    if section in raw:
        raw = raw[section]
    return _merge(defaults, raw, section)


def save_default_config(path, defaults, section):
    """Write a starter config so the user has something to edit."""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump({section: defaults}, f, indent=2)


def resolve_paths(config, base_dir, path_keys=("watch_dirs", "log_files", "key_file")):
    """Make relative paths absolute, relative to the project root."""
    resolved = dict(config)
    for key in path_keys:
        value = resolved.get(key)
        if isinstance(value, list):
            resolved[key] = [os.path.join(base_dir, p) for p in value]
        elif isinstance(value, str) and value:
            resolved[key] = os.path.join(base_dir, value)
    return resolved


def apply_overrides(config, overrides):
    """Apply non-None command-line overrides onto a loaded config dict.

    Lets one agent config file run several agents, e.g.:
        python run_agent.py --name agent-2 --interval 2
    """
    merged = dict(config)
    for key, value in overrides.items():
        if value is not None:
            merged[key] = value
    return merged
