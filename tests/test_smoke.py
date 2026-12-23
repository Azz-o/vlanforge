from typer.testing import CliRunner

from vlanforge import __version__
from vlanforge.cli.main import app

runner = CliRunner()


def test_version() -> None:
    res = runner.invoke(app, ["--version"])
    assert res.exit_code == 0
    assert f"vlanforge {__version__}" in res.stdout


def test_help_lists_core_commands() -> None:
    res = runner.invoke(app, ["--help"])
    assert res.exit_code == 0
    for cmd in ("init", "import", "validate", "advise", "plan", "generate", "doctor", "web"):
        assert cmd in res.stdout

