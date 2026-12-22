from importlib.metadata import version, PackageNotFoundError

from ._version import SOURCE_VERSION

try:
    # The distribution is published as tokenwatch-cli (pyproject `name`).
    # Querying "tokenwatch" would never match and __version__ would always
    # fall back for pip installs.
    __version__ = version("tokenwatch-cli")
except PackageNotFoundError:
    __version__ = SOURCE_VERSION
