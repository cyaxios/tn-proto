"""Governed data, signed releases and application sessions."""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("tn-proto")
except PackageNotFoundError:
    __version__ = "0+unknown"

from . import governed, providers
from .governed import (
    AdmissionContext,
    AttachmentContext,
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
    GovernedError,
    GovernedNumber,
    GovernedString,
    GovernedObject,
    LineageVerifier,
    NotAPublisher,
    NotEntitled,
    ObjectRegisters,
    PolicyDag,
    PolicyParent,
    PolicyRelation,
    PolicyRevision,
    PolicyRevisionDraft,
    ReleaseContext,
    Session,
    SessionClosed,
    UseContext,
    UseDenied,
    VerificationError,
    VerifiedLineage,
    Workflow,
)
