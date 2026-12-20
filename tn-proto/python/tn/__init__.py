"""Governed data, signed releases and application sessions."""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("tn-proto")
except PackageNotFoundError:
    __version__ = "0+unknown"

from . import governed, providers
from .governed import (
    ContractBinding,
    DataObject,
    DatasetBinding,
    DatasetCatalog,
    DatasetEdition,
    DatasetEditionDraft,
    DatasetSelection,
    EvaluatorArtifactSet,
    Governance,
    GovernedDraft,
    GovernedObject,
    LineageVerifier,
    ObjectRegisters,
    PolicyDag,
    PolicyParent,
    PolicyRelation,
    PolicyRevision,
    PolicyRevisionDraft,
    Session,
    UseContext,
    VerifiedLineage,
    Workflow,
)
