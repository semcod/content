"""Content service: the lockerless vault, published as HTTP + JSON."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("content")
except PackageNotFoundError:  # source checkout
    __version__ = "0.1.0"

__all__ = ["__version__"]
