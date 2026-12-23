"""Makes fake login logs for a made-up company, plus an answer key.

Nothing in this package reads config.toml or imports the detection rules. The
simulator must not know what the detector looks for, or the scores mean nothing.
"""

from .simulate import simulate

__all__ = ["simulate"]
