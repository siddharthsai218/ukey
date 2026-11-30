"""Install a systemd unit pointing to this checkout and the selected settings file."""
from pathlib import Path
import os
import sys
import tempfile


def unit_path(path: Path) -> str:
    value = str(path.absolute())
    if any(ord(char) < 32 for char in value):
        raise ValueError("Control characters in installation paths are unsupported")
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")


def install(directory: Path, config: Path) -> None:
    root = Path(__file__).resolve().parents[1]
    template = (root / "systemd/ukey.service").read_text()
    # Each placeholder occurs inside a quoted ExecStart argument.
    rendered = template.replace("%h/.local/share/ukey", unit_path(root))
    rendered = rendered.replace('"%h/.config/ukey/config.json"', '"' + unit_path(config) + '"')
    with tempfile.NamedTemporaryFile(mode="w", dir=directory, delete=False) as handle:
        try:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(handle.name, directory / "ukey.service")
        finally:
            Path(handle.name).unlink(missing_ok=True)


if __name__ == "__main__":
    install(Path(sys.argv[1]), Path(sys.argv[2]).expanduser())
