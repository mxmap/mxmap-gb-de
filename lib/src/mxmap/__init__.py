"""mxmap: find the mail provider of a domain from public DNS.

`AsyncClassifier.classify` is safe to share across concurrent calls. To tune DNS or to supply
your own resolver, import `DnsResolver`, `Resolver`, and `DnsLookupError` from `mxmap.resolver`.
"""

import logging
from importlib.metadata import version

from .classifier import AsyncClassifier
from .models import Check, ClassificationResult, Evidence, MxRecord, Network, Provider, SignalKind

__version__ = version("mxmap")

logging.getLogger(__name__).addHandler(logging.NullHandler())

__all__ = [
    "AsyncClassifier",
    "Check",
    "ClassificationResult",
    "Evidence",
    "MxRecord",
    "Network",
    "Provider",
    "SignalKind",
    "__version__",
]
