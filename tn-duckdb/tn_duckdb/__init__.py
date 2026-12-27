"""Signed, policy-governed DuckDB aggregate reports."""

from .connection import Connection, Result, connect
from .policy import Metric, PolicyError, Rule

__all__ = ["Connection", "Metric", "PolicyError", "Result", "Rule", "connect"]
