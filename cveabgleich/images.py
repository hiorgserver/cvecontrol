"""Image-Namen zerlegen."""


def split_image(ref):
    """'ghcr.io/org/app:1.2@sha256:..' -> ('org/app', '1.2')"""
    ref = ref.split("@")[0]
    head, _, tail = ref.rpartition("/")
    name, _, tag = tail.partition(":")
    parts = [p for p in head.split("/") if p]
    if parts and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        parts = parts[1:]
    if parts == ["library"]:
        parts = []
    return "/".join(parts + [name]), tag
