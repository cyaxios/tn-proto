//! A result may narrow the destinations of its inputs. An absent list is unrestricted.
use super::{invalid, Governance};
use crate::Result;
use std::collections::BTreeSet;

pub(super) const FIELD: &str = "allowed_destinations";

pub(super) fn checked(names: Vec<String>) -> Result<BTreeSet<String>> {
    let mut unique = BTreeSet::new();
    for name in names {
        if name.trim().is_empty() || name.trim() != name || name.chars().any(char::is_control) {
            return Err(invalid(
                "destination must be a nonempty, unpadded name without controls",
            ));
        }
        if !unique.insert(name) {
            return Err(invalid("destination names must be distinct"));
        }
    }
    if unique.is_empty() {
        return Err(invalid("a destination list cannot be empty"));
    }
    Ok(unique)
}

impl Governance {
    /// Additional restrictions on release, independent of the contract's permitted uses.
    pub fn allowed_destinations(&self) -> Result<Option<BTreeSet<String>>> {
        self.get(FIELD)
            .map(|value| {
                let names = serde_json::from_value(value.clone())
                    .map_err(|_| invalid("allowed_destinations must be a list of strings"))?;
                checked(names)
            })
            .transpose()
    }

    pub(super) fn narrow(&mut self, restriction: Option<BTreeSet<String>>) -> Result<()> {
        let Some(mut names) = restriction else {
            return Ok(());
        };
        if let Some(existing) = self.allowed_destinations()? {
            names.retain(|name| existing.contains(name));
        }
        if names.is_empty() {
            return Err(invalid("no destination is permitted by all inputs"));
        }
        self.fields
            .insert(FIELD.into(), serde_json::to_value(names)?);
        Ok(())
    }
}
