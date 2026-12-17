from .crtsh import Crtsh
from .certspotter import CertSpotter
from .hackertarget import HackerTarget
from .mx import MxSource
from .spf import SpfSource
from .subdomains import SubdomainSource

ALL_SOURCES = [
    Crtsh(),
    CertSpotter(),
    HackerTarget(),
    MxSource(),
    SpfSource(),
    SubdomainSource(),
]