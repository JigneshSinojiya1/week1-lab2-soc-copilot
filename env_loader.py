import os


def load_env(path: str = ".env") -> None:
    """Load KEY=VALUE pairs from .env if present (local dev).

    Handles UTF-8 with BOM and UTF-16 files (common on Windows Notepad/PowerShell).
    """
    if not os.path.exists(path):
        return

    lines = None
    for encoding in ("utf-8-sig", "utf-16", "utf-8"):
        try:
            with open(path, encoding=encoding) as f:
                lines = f.readlines()
            break
        except (UnicodeError, UnicodeDecodeError):
            continue
    if lines is None:
        return

    for line in lines:
        line = line.strip().lstrip("\ufeff")
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lstrip("\ufeff")
        value = value.strip().strip("'").strip('"')
        if key and key not in os.environ:
            os.environ[key] = value
