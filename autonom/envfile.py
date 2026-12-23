"""Read the settings AuToNoM understands from .env. Other names are ignored."""

KEYS = ("OPENCODE_API_KEY", "OPENROUTER_API_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "AUTONOM_MODEL")


def load(path):
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    values = {}
    for line in text.splitlines():
        line = line.strip().removeprefix("export ")
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if sep and key in KEYS and value:
            values[key] = value
    return values


def model_ref(name):
    """Turn 'provider/model' into OpenCode's model reference."""
    provider, _, model = name.partition("/")
    if not provider or not model:
        # Never repeat the value: a key pasted on the wrong line would be shown.
        raise ValueError("AUTONOM_MODEL must be provider/model; keys go on the "
                         "*_API_KEY lines")
    return {"providerID": provider, "id": model}
