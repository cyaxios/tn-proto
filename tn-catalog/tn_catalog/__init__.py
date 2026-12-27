"""Policy resolution for adapters that explicitly select Unity Catalog."""

from .catalog import UnityCatalog
from .publication import stage_edition
from .unity import CatalogError

__all__ = ["CatalogError", "UnityCatalog", "stage_edition"]
