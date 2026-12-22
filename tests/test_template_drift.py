"""The template setup.sh must be the same as setup.sh of maya-agent-kit. Select it with `-m drift`."""
from __future__ import annotations

import urllib.error
import urllib.request

import pytest

from maya_creds_cli.cli import TEMPLATES

SOURCE = "https://raw.githubusercontent.com/npstash/maya-agent-kit/main/setup.sh"


@pytest.mark.drift
def test_the_setup_script_is_the_same_as_in_maya_agent_kit() -> None:
    try:
        with urllib.request.urlopen(SOURCE, timeout=30) as response:
            remote: bytes = response.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        pytest.fail(f"the network is the cause: {SOURCE} cannot be downloaded: {exc}")
    local = (TEMPLATES / "setup.sh").read_bytes()
    assert local == remote, f"src/maya_creds_cli/templates/setup.sh is not the same as {SOURCE}: copy it again"
