//! Adding admitted policies, dataset bindings, and causal inputs to a working copy.
//! Each change is built on a candidate governance and applied only on success.
use super::{DataObject, Inclusion};
use crate::governed::contracts::{base_contract, merge_policies};
use crate::governed::dataset::merge_bindings;
use crate::governed::destinations;
use crate::governed::{invalid, AttachmentContext, DatasetSelection, Governance, SourceReference};
use crate::{Error, Result};
use std::collections::HashSet;

impl DataObject {
    /// Limit releases to the named destinations that every input also permits.
    pub fn restrict_destinations(&mut self, destinations: Vec<String>) -> Result<()> {
        self.governance
            .narrow(Some(destinations::checked(destinations)?))?;
        self.changed();
        Ok(())
    }

    /// Receipt has already verified this private accepted selection against the source.
    pub(crate) fn bind_selection(&mut self, selection: &DatasetSelection) -> Result<()> {
        let mut candidate = self.governance.clone();
        merge_bindings(&mut candidate, [selection.binding()])?;
        self.governance = candidate;
        self.changed();
        Ok(())
    }
    /// Add an authority-approved policy without replacing any existing contract.
    pub fn attach<F>(&mut self, authority: &str, policy: Governance, decide: F) -> Result<()>
    where
        F: FnOnce(&AttachmentContext<'_>) -> Result<bool>,
    {
        crate::trust::parse_ed25519_did_key(authority)
            .map_err(|_| invalid("attachment authority requires a DID"))?;
        let additional = policy.policies()?;
        let context = AttachmentContext {
            authority,
            data: self,
            policy: &policy,
        };
        if !decide(&context)? {
            return Err(Error::UseDenied {
                operation: "policy.attach".to_owned(),
            });
        }
        let mut candidate = self.governance.clone();
        candidate.narrow(policy.allowed_destinations()?)?;
        merge_policies(&mut candidate, additional)?;
        self.governance = candidate;
        self.changed();
        Ok(())
    }
    /// Build an unpublished result from explicit fields and the inputs' governance.
    /// Each input must have causal references to signed publications. Local edits
    /// do not become publications. Release an edit first to reference that version.
    pub fn derive(
        &self,
        object_type: &str,
        group: &str,
        fields: impl serde::Serialize,
        inputs: Vec<Inclusion>,
    ) -> Result<Self> {
        if self.sources.is_empty() || inputs.iter().any(|input| input.sources.is_empty()) {
            return Err(invalid("each derived input requires a signed source"));
        }
        let mut output = Self::new(object_type, base_contract(&self.governance), group, fields)?;
        output.include_all(std::iter::once(self.inclusion()?).chain(inputs))?;
        Ok(output)
    }

    /// Include another admitted input's causal references and every attached policy.
    /// Data assignment stays explicit; the additional source object remains available to its owner.
    pub fn include(&mut self, other: &Self) -> Result<()> {
        self.include_all([other.inclusion()?])
    }
    /// The contracts, dataset bindings and causal references this object contributes.
    pub fn inclusion(&self) -> Result<Inclusion> {
        Ok(Inclusion {
            policies: self.policies()?,
            bindings: self.dataset_bindings()?,
            destinations: self.governance.allowed_destinations()?,
            sources: self.sources.clone(),
        })
    }
    /// Include several admitted inputs with one merge over their references.
    pub fn include_all(&mut self, inputs: impl IntoIterator<Item = Inclusion>) -> Result<()> {
        let mut candidate = self.governance.clone();
        let mut policies = Vec::new();
        let mut bindings = Vec::new();
        let mut known: HashSet<SourceReference> = self.sources.iter().cloned().collect();
        let mut sources = self.sources.clone();
        for input in inputs {
            candidate.narrow(input.destinations)?;
            policies.extend(input.policies);
            bindings.extend(input.bindings);
            for source in input.sources {
                if known.insert(source.clone()) {
                    sources.push(source);
                }
            }
        }
        merge_policies(&mut candidate, policies)?;
        merge_bindings(&mut candidate, bindings)?;
        self.governance = candidate;
        self.sources = sources;
        self.changed();
        Ok(())
    }
}
