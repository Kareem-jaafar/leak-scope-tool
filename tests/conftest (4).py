"""Shared fixtures for the LeakScope test suite.

Nothing in here may reach the network: DNS is answered from a fixed table, the
resolution cache is cleared between tests, and every test that needs HTTP
installs its own fake transport.
"""
import importlib.util
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import netguard  # noqa: E402  (after the path fix above)

PUBLIC_IP = "93.184.216.34"


def load(name: str, filename: str):
    """Load a module from the repository root by file name."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def offline_netguard(monkeypatch):
    """Answer DNS locally and reset the policy before every test."""
    netguard.clear_cache()
    monkeypatch.setattr(netguard, "resolve_host", lambda host, ttl=0: (PUBLIC_IP,))
    netguard.configure(allow_private=False)
    yield
    netguard.clear_cache()


@pytest.fixture
def allow_private():
    """Turn the private-address rule off for one test, as --allow-private does."""
    netguard.configure(allow_private=True)
    yield
    netguard.configure(allow_private=False)
