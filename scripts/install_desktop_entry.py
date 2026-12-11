"""Install the application-menu shortcut for the owner-authenticated hub."""
import os
from pathlib import Path
import tempfile


def install(data_home: Path, root: Path):
    path = str(root.resolve())
    if any(ord(char) < 32 for char in path):
        raise ValueError("Control characters in installation paths are unsupported")
    # Desktop entry string escaping is applied after Exec argument quoting.
    executable = "".join("\\" + char if char in '"`$\\' else char for char in path + "/scripts/ukey")
    executable = executable.replace("\\", "\\\\").replace("%", "%%")
    icon = (path + "/assets/ukey-logo.png").replace("\\", "\\\\")
    entry = (
        "[Desktop Entry]\nType=Application\nName=uKey Hub\n"
        "Comment=Pair a phone and manage the uKey authenticator\n"
        f'Exec="{executable}" hub\nIcon={icon}\n'
        "Terminal=false\nCategories=Utility;Security;\n"
    )
    folder = data_home / "applications"
    folder.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", dir=folder, delete=False) as handle:
        try:
            handle.write(entry)
            handle.flush()
            os.replace(handle.name, folder / "org.ukey.Hub.desktop")
        finally:
            Path(handle.name).unlink(missing_ok=True)


if __name__ == "__main__":
    install(Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share"),
            Path(__file__).resolve().parents[1])
