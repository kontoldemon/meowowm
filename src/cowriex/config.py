"""Configuration loader for Cowrie-X (YAML file + environment variable overrides)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, SecretStr


def secret_to_str(value: SecretStr | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, SecretStr):
        return value.get_secret_value()
    return str(value)


class HoneypotSettings(BaseModel):
    listen_host: str = "0.0.0.0"
    ssh_port: int = 2222
    host_key_path: str = "var/lib/cowrie-x/ssh_host_ed25519_key"
    ssh_banner: str = "OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
    hostname: str = "prod-node-01"
    os_version: str = "Ubuntu 24.04.1 LTS"
    prompt_user: str = "root"
    prompt_path: str = "~"
    auth_accept_after: int = 2
    banner_delay: float = 0.08
    max_connections: int = 200
    max_per_ip_per_minute: int = 30
    tty_log_dir: str = "var/log/cowrie-x/tty"
    enable_tty_log: bool = True
    download_dir: str = "var/lib/cowrie-x/downloads"
    enable_download_capture: bool = True


class DeceptionSettings(BaseModel):
    level: str = "full"  # "full" or "restricted"
    seed_canary_keys: bool = True
    hassh_action: str = "monitor"  # "monitor" or "drop"
    hassh_threshold: int = 80


class FingerprintingSettings(BaseModel):
    enable_hassh: bool = True
    geoip_db_path: str = ""


class LLMSettings(BaseModel):
    provider: str = "openai"
    model: str = "openai/gpt-4o-mini"
    endpoint: str = ""
    api_key: SecretStr = Field(default_factory=lambda: SecretStr(""))
    fallback_models: list[str] = Field(default_factory=list)
    temperature: float = 0.3
    max_tokens: int = 1600
    timeout_seconds: float = 8.0
    global_hourly_limit: int = 60
    session_call_limit: int = 12
    prompt_sanitization: bool = True
    deception_mode: str = "realistic"
    enable_sandbox: bool = False
    response_policy_enabled: bool = True
    blocked_command_prefixes: list[str] = Field(default_factory=list)
    llm_safe_fallback_enabled: bool = True
    max_output_chars: int = 4000
    response_template_max_lines: int = 60


class AnomalySettings(BaseModel):
    enabled: bool = True
    state_path: str = "var/lib/cowrie-x/anomaly_model.json"
    window_size: int = 100


class OutputSettings(BaseModel):
    format: str = "cowriex"  # "cowriex" or "cowrie" (SIEM-compatible event IDs)
    jsonl_enabled: bool = True
    jsonl_path: str = "var/log/cowrie-x/events.jsonl"
    jsonl_max_bytes: int = 50_000_000
    jsonl_backup_count: int = 3
    console_enabled: bool = True
    webhook_url: str = ""
    webhook_min_risk: int = 70
    syslog_host: str = ""
    syslog_port: int = 514


class HTTPTrapSettings(BaseModel):
    enabled: bool = False
    listen_host: str = "0.0.0.0"
    port: int = 8081


class DNSTrapSettings(BaseModel):
    enabled: bool = False
    listen_host: str = "0.0.0.0"
    port: int = 5353
    reply_ip: str = "10.0.0.4"


class TelnetTrapSettings(BaseModel):
    enabled: bool = False
    listen_host: str = "0.0.0.0"
    port: int = 2323


class ProtocolsSettings(BaseModel):
    http: HTTPTrapSettings = Field(default_factory=HTTPTrapSettings)
    dns: DNSTrapSettings = Field(default_factory=DNSTrapSettings)
    telnet: TelnetTrapSettings = Field(default_factory=TelnetTrapSettings)


class Settings(BaseModel):
    honeypot: HoneypotSettings = Field(default_factory=HoneypotSettings)
    deception: DeceptionSettings = Field(default_factory=DeceptionSettings)
    fingerprinting: FingerprintingSettings = Field(default_factory=FingerprintingSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    anomaly: AnomalySettings = Field(default_factory=AnomalySettings)
    output: OutputSettings = Field(default_factory=OutputSettings)
    protocols: ProtocolsSettings = Field(default_factory=ProtocolsSettings)


def _apply_env_overrides(data: dict[str, Any]) -> dict[str, Any]:
    env_map: list[tuple[str, tuple[str, str], Any]] = [
        ("COWRIEX_LISTEN_HOST", ("honeypot", "listen_host"), str),
        ("COWRIEX_SSH_PORT", ("honeypot", "ssh_port"), int),
        ("COWRIEX_SSH_BANNER", ("honeypot", "ssh_banner"), str),
        ("COWRIEX_HOSTNAME", ("honeypot", "hostname"), str),
        ("COWRIEX_AUTH_ACCEPT_AFTER", ("honeypot", "auth_accept_after"), int),
        ("COWRIEX_MAX_PER_IP", ("honeypot", "max_per_ip_per_minute"), int),
        ("COWRIEX_DECEPTION_LEVEL", ("deception", "level"), str),
        ("COWRIEX_HASSH_ACTION", ("deception", "hassh_action"), str),
        ("COWRIEX_GEOIP_DB", ("fingerprinting", "geoip_db_path"), str),
        ("COWRIEX_JSONL_PATH", ("output", "jsonl_path"), str),
        ("COWRIEX_OUTPUT_FORMAT", ("output", "format"), str),
        ("COWRIEX_WEBHOOK_URL", ("output", "webhook_url"), str),
        ("COWRIEX_SYSLOG_HOST", ("output", "syslog_host"), str),
        ("LLM_PROVIDER", ("llm", "provider"), str),
        ("LLM_MODEL", ("llm", "model"), str),
        ("LLM_ENDPOINT", ("llm", "endpoint"), str),
        ("LLM_API_KEY", ("llm", "api_key"), str),
    ]
    for env_key, (section, field), caster in env_map:
        raw = os.environ.get(env_key)
        if raw is not None and raw != "":
            data.setdefault(section, {})
            data[section][field] = caster(raw)
    return data


def load_settings(config_path: str | Path | None = None) -> Settings:
    data: dict[str, Any] = {}
    if config_path is not None:
        p = Path(config_path)
        if p.exists():
            loaded = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            if isinstance(loaded, dict):
                data = loaded
    data = _apply_env_overrides(data)
    return Settings.model_validate(data)
