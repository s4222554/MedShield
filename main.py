"""Start the MedShield web app, or run its verification demo with --demo."""

import subprocess
import sys
from pathlib import Path


def main() -> int:
    project_folder = Path(__file__).resolve().parent
    environment_python = project_folder / ".venv" / "Scripts" / "python.exe"
    current_python = Path(sys.executable).resolve()

    if environment_python.is_file() and current_python != environment_python.resolve():
        command = [str(environment_python), str(Path(__file__).resolve())]
        command.extend(sys.argv[1:])
        return subprocess.call(command)

    from medshield.app_runner import main as run_medshield

    arguments = sys.argv[1:]
    if not arguments:
        arguments = ["--serve"]
    elif arguments == ["--demo"]:
        arguments = []

    return run_medshield(arguments)


if __name__ == "__main__":
    raise SystemExit(main())
