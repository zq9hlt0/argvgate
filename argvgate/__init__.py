"""argvgate: a policy gate for coding-agent tool calls, built on a real shell parser."""

__version__ = "0.1.0"

from .engine import Decision, Engine, Finding  # noqa: E402
from .policy import Policy, PolicyError, from_dict, load  # noqa: E402

__all__ = ["Decision", "Engine", "Finding", "Policy", "PolicyError", "from_dict", "load", "__version__"]
