//! Catalog replication transports signed TN records. The filenames only order delivery.
use super::*;
use std::{fs, io::Read, path::Path};
use tn_core::governed::PolicyRelation;

const MAX_BATCH_BYTES: u64 = 16 * 1024 * 1024;

/// A signed revision can replace a parent for one dataset grant without
/// invalidating other datasets or grants that still use the parent.
#[derive(Clone, Default)]
pub(super) struct Superseded(BTreeMap<String, BTreeSet<(String, String, String)>>);

impl Superseded {
    fn grant(edition: &DatasetEdition) -> (String, String, String) {
        (
            edition.writer().into(),
            edition.dataset().into(),
            edition.grant_ref().into(),
        )
    }

    pub(super) fn record(&mut self, edition: &DatasetEdition, dag: &PolicyDag) {
        // DatasetCatalog has resolved every binding and checked its scope.
        for binding in edition.contracts() {
            let Some(child) = dag.get(binding.revision_id()) else {
                continue;
            };
            for edge in child.parents() {
                if edge.relation() == PolicyRelation::Revise
                    && dag.get(edge.revision_id()).is_some_and(|parent| {
                        child.writer() == parent.writer()
                            && child.scope() == parent.scope()
                            && child.governance().governed_by() == parent.governance().governed_by()
                    })
                {
                    self.0
                        .entry(edge.revision_id().into())
                        .or_default()
                        .insert(Self::grant(edition));
                }
            }
        }
    }

    fn applies(&self, edition: &DatasetEdition) -> bool {
        edition.contracts().iter().any(|b| {
            self.0
                .get(b.revision_id())
                .is_some_and(|grants| grants.contains(&Self::grant(edition)))
        })
    }
}

pub(crate) enum InputCatalog {
    Static(Arc<GovernedInputRuntime>),
    Live {
        directory: PathBuf,
        state: Mutex<(u64, Arc<GovernedInputRuntime>)>,
    },
}

fn invalid() -> TnLlamaError {
    refused("tn_governed_catalog_update_invalid")
}

impl InputCatalog {
    pub(crate) fn new(input: GovernedInputRuntime) -> Result<Self, TnLlamaError> {
        let Some(dir) = &input.config.catalog_updates_dir else {
            return Ok(Self::Static(Arc::new(input)));
        };
        if !dir.is_absolute() || !dir.is_dir() {
            return Err(invalid());
        }
        let directory = dir.canonicalize().map_err(|_| invalid())?;
        if let Some(store) = std::env::var_os("TN_GOVERNANCE_STORE") {
            let shared = Path::new(&store).canonicalize().map_err(|_| invalid())?;
            if directory.starts_with(&shared) || shared.starts_with(&directory) {
                return Err(invalid());
            }
        }
        Ok(Self::Live {
            directory,
            state: Mutex::new((1, Arc::new(input))),
        })
    }

    /// Existing sessions hold an immutable snapshot until their release checks
    /// finish. An invalid batch cannot install a partial catalog or consume its number.
    pub(crate) fn snapshot(&self) -> Result<Arc<GovernedInputRuntime>, TnLlamaError> {
        let (directory, state) = match self {
            Self::Static(input) => return Ok(Arc::clone(input)),
            Self::Live { directory, state } => (directory, state),
        };
        let mut current = state.lock().map_err(|_| invalid())?;
        loop {
            let path = directory.join(format!("{}.json", current.0));
            let entry = match fs::symlink_metadata(&path) {
                Ok(entry) => entry,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && directory.is_dir() => {
                    return Ok(Arc::clone(&current.1));
                }
                Err(_) => return Err(invalid()),
            };
            if !entry.is_file() || entry.len() > MAX_BATCH_BYTES {
                return Err(invalid());
            }
            let mut bytes = Vec::new();
            fs::File::open(path)
                .map_err(|_| invalid())?
                .take(MAX_BATCH_BYTES + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| invalid())?;
            if bytes.len() as u64 > MAX_BATCH_BYTES {
                return Err(invalid());
            }
            let update: MetadataStore =
                serde_json::from_value(parse_duplicate_safe_json(&bytes).map_err(|_| invalid())?)
                    .map_err(|_| invalid())?;
            let next = current.0.checked_add(1).ok_or_else(invalid)?;
            let snapshot = current.1.extend(update)?;
            *current = (next, Arc::new(snapshot));
        }
    }
}

impl GovernedInputRuntime {
    pub(super) fn accepts_signed_catalog(
        &self,
        context: &AdmissionContext<'_>,
    ) -> tn_core::Result<bool> {
        if let Some(selection) = &self.source_selection {
            if context.object().id() == selection.source_object_id() {
                selection.verify_context(context)?;
                if self.superseded.applies(selection.record()) {
                    return Ok(false);
                }
                if context.governance().dataset_bindings()?.is_empty() {
                    return Ok(true);
                }
            }
        }
        if !self.catalog.accepts(context, &self.dag)? {
            return Ok(false);
        }
        // TN verifies exact editions, scope, use and complete rule equality.
        // Every policy must also be backed by a signed edition on this object.
        let bindings = context.governance().dataset_bindings()?;
        for binding in &bindings {
            let Some(edition) = self.catalog.get(binding.edition_record_id()) else {
                return Ok(false);
            };
            if self.superseded.applies(edition) {
                return Ok(false);
            }
        }
        Ok(context.policies()?.iter().all(|policy| {
            bindings.iter().any(|binding| {
                binding
                    .contracts()
                    .iter()
                    .any(|c| Some(c.revision_id()) == policy.revision_id())
            })
        }))
    }

    fn extend(&self, mut metadata: MetadataStore) -> Result<Self, TnLlamaError> {
        let config = self.config.clone();
        if metadata.policy_revisions.is_empty()
            && metadata.dataset_editions.is_empty()
            && metadata.publications.is_empty()
        {
            return Err(invalid());
        }
        if !metadata.claim_records.is_empty() || !metadata.action_records.is_empty() {
            return Err(invalid());
        }
        metadata.claim_records = self.claim_records.clone();
        metadata.action_records = self.action_records.clone();
        Self::assemble(config, Arc::clone(&self.reader), metadata, Some(self))
    }
}
