"""Compose never forwards a value from .env into a container unless the service

lists it: a setting missing from `environment:` is silently ignored, which for
ALLOWED_TARGET_RANGES means scanning without the limit the operator set.
"""
from pathlib import Path

import pytest
import yaml

from core.config import Settings

ROOT = Path(__file__).resolve().parent.parent
# Fixed paths inside the container, matched by the compose volumes.
NOT_OPERATOR_SETTINGS = {"REPORTS_DIR", "DB_DIR"}


@pytest.mark.parametrize("compose_file", ["docker-compose.yml", "docker-compose.host-ollama.yml"])
def test_compose_forwards_every_setting_with_the_same_default(compose_file):
    compose = yaml.safe_load((ROOT / compose_file).read_text(encoding="utf-8"))
    forwarded = dict(entry.split("=", 1) for entry in compose["services"]["framework"]["environment"])
    settings = {name.upper(): field.default for name, field in Settings.model_fields.items()}

    assert set(settings) - NOT_OPERATOR_SETTINGS == set(forwarded)
    for name, default in settings.items():
        if name in NOT_OPERATOR_SETTINGS or name == "OLLAMA_BASE_URL":  # set per compose file
            continue
        expected = str(default).lower() if isinstance(default, bool) else str(default)
        assert forwarded[name] == f"${{{name}:-{expected}}}"
