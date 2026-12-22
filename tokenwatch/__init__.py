from ._version import SOURCE_VERSION


def __getattr__(name):
    """Resolve ``__version__`` lazily (PEP 562).

    Importing importlib.metadata at package-import time pulls email/socket on
    some Python versions, which made ``import tokenwatch.<anything>`` look
    like it touched the network stack. Only an actual attribute access pays
    for it.
    """
    if name == "__version__":
        from importlib.metadata import PackageNotFoundError, version
        try:
            # The distribution is published as tokenwatch-cli (pyproject
            # `name`); querying "tokenwatch" would never match.
            return version("tokenwatch-cli")
        except PackageNotFoundError:
            return SOURCE_VERSION
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
