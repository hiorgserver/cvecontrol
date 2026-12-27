"""Liest Einstellungen aus .env; bereits gesetzte Umgebungsvariablen haben Vorrang."""
import os
import stat

from .sources import SourceError


def others_can_read(path):
    """Unter Windows immer False: Dort regeln ACLs den Zugriff, st_mode sagt darueber nichts aus."""
    return os.name != "nt" and bool(os.stat(path).st_mode & (stat.S_IRWXG | stat.S_IRWXO))


def load_env(path=None):
    path = path or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if not os.path.exists(path):
        return
    values = {}
    with open(path, encoding="utf-8") as f:
        for number, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            name, sep, value = line.partition("=")
            name, value = name.strip(), value.strip()
            if name.startswith("export "):
                name = name[7:].strip()
            if not sep or not name.isidentifier():
                raise SourceError("%s, Zeile %d: erwartet wird NAME=WERT" % (path, number))
            if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            if value:
                values[name] = value
    if any(n.endswith("_KEY") for n in values) and others_can_read(path):
        raise SourceError("%s ist für andere Benutzer zugänglich, bitte 'chmod 600 .env' ausführen" % path)
    for name, value in values.items():
        os.environ.setdefault(name, value)
