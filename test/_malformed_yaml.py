"""YAML texts that do not parse, each with a secret on the line the parser
quotes (F-176 Premise), shared by the describe_error and km publish tests."""

SECRET = "secretsecret"

# shape → (text, the 1-based line and column of the problem mark)
SHAPES = {
    "unclosed quote": (f'password: "{SECRET}\nuser: bob\n', "line 3, column 1"),
    "scan error": (f"password: @{SECRET}\n", "line 1, column 11"),
    "duplicate key": (f"password: {SECRET}\npassword: other\n", "line 2, column 1"),
    "undefined alias": (f"password: {SECRET}\nother: *{SECRET}\n", "line 2, column 8"),
    "bad indent": (f"a:\n  user: bob\n password: {SECRET}\n", "line 3, column 2"),
}

# The shapes PyYAML (manifests, targets files) rejects: it takes the last of
# two equal keys. ruamel (yaml_file's target files) rejects all of SHAPES.
PYYAML_SHAPES = [shape for shape in SHAPES if shape != "duplicate key"]

# Texts that PyYAML and ruamel both fail to load with an error that is not a
# YAMLError (ValueError, KeyError), whose own text quotes the secret. km's
# load_yaml raises them as a YAMLLoadError, which km prints by type alone.
TAGGED = {
    "!!int": f"password: !!int {SECRET}\n",
    "!!bool": f"password: !!bool {SECRET}\n",
}
PYYAML_FAILURES = PYYAML_SHAPES + list(TAGGED)
FAILURES = list(SHAPES) + list(TAGGED)


def text_and_ending(shape: str) -> tuple[str, str]:
    """The text of ``shape`` (from SHAPES or TAGGED) and the end of the
    error line km prints for it."""
    if shape in TAGGED:
        return TAGGED[shape], "YAMLLoadError\n"
    text, where = SHAPES[shape]
    return text, f"Error: {where}\n"
