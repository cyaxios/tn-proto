use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;

use hmac::Hmac;
use serde_json::{Map, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::canonical::canonical_bytes;
use crate::cipher::GroupCipher;
use crate::sealed_object::GroupBlock;
use crate::{Error, Result};

use super::binding::{self, Input};
use super::object::parse_json;
use super::policy::string_field;
use super::route::{AdmittedRoute, Route, Stop};
use super::{
    invalid, validate_group, DatasetSelection, Governance, GovernedObject, UseContext,
    GOVERNANCE_GROUP,
};

mod admission;
mod opened;
mod prepared;
#[cfg(test)]
mod tests;

use admission::selected_groups;
pub use admission::{AdmittedObject, GovernanceView};
pub use opened::OpenedObject;
use prepared::Keys;

/// An object a reader receives: exact wire text, parsed and verified on receipt,
/// or an object already verified, which is used as is.
pub enum Incoming<'a> {
    /// Exact transport text, parsed and verified on receipt.
    Wire(&'a str),
    /// An object `GovernedObject::parse` already verified.
    Object(&'a GovernedObject),
}

impl<'a> From<&'a str> for Incoming<'a> {
    fn from(wire: &'a str) -> Self {
        Self::Wire(wire)
    }
}

impl<'a> From<&'a String> for Incoming<'a> {
    fn from(wire: &'a String) -> Self {
        Self::Wire(wire)
    }
}

impl<'a> From<&'a GovernedObject> for Incoming<'a> {
    fn from(object: &'a GovernedObject) -> Self {
        Self::Object(object)
    }
}

impl<'a> Incoming<'a> {
    fn object(self) -> Result<Cow<'a, GovernedObject>> {
        match self {
            Self::Wire(wire) => GovernedObject::parse(wire).map(Cow::Owned),
            Self::Object(object) => Ok(Cow::Borrowed(object)),
        }
    }
}

mod cache;
pub use cache::{GovernanceCacheConfig, GovernanceCacheStats, PolicyCacheStats};
type CachedGovernance = (Arc<Governance>, Option<String>);

/// Reader material indexed by group. Multiple candidates support retained
/// keys and objects from different publishers.
#[derive(Default)]
pub struct GovernedReader {
    pub(crate) access: super::Access,
    #[cfg(feature = "fs")]
    pub(crate) codec: Option<Arc<super::compression::Codec>>,
    cache: Option<Box<cache::Cache>>,
    groups: BTreeMap<String, Vec<Arc<dyn GroupCipher>>>,
    indexes: BTreeMap<String, Hmac<Sha256>>,
    // Adding a group preserves the reader but changes its capability snapshot.
    origin: Arc<()>,
    identity: Arc<()>,
}

impl GovernedReader {
    /// Apply the configured governance codec and cache to a reader built from kits.
    #[cfg(feature = "fs")]
    pub fn with_governance_delivery(mut self) -> Result<Self> {
        self.codec = super::compression::Codec::configured()?;
        self.clear_governance_cache();
        self.identity = Arc::new(());
        self.configured_cache()
    }

    /// Operation-only receipt. Use [`Self::receive_for`] to bind the
    /// complete use, reader context and selected groups before opening data.
    pub fn receive<'a, I, S, F>(
        &self,
        source: impl Into<Incoming<'a>>,
        operation: &str,
        groups: I,
        decide: F,
    ) -> Result<super::DataObject>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: FnOnce(&super::AdmissionContext<'_>) -> Result<bool>,
    {
        let object = source.into().object()?;
        let admitted = self
            .governance(&object)?
            .authorize_with(operation, decide)?;
        super::DataObject::from_opened(self.open(&admitted, groups)?)
    }

    /// Verify the exact source and any edition selections, admit its complete use
    /// and selected groups, then open business data under this reader.
    ///
    /// A selected group the source carries in a whole input object opens from its
    /// nearest holder. Every object on the path to that holder must accept the
    /// use of the group, the source first, and each selection is verified against
    /// the object it pins before any decision. The source stays the working
    /// copy's input; each holder's policies and bindings join its governance.
    pub fn receive_for<'a, 's, I, S, F>(
        &self,
        source: impl Into<Incoming<'a>>,
        use_context: &UseContext,
        groups: I,
        selections: impl IntoIterator<Item = &'s DatasetSelection>,
        decide: F,
    ) -> Result<super::DataObject>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: FnMut(&super::AdmissionContext<'_>) -> Result<bool>,
    {
        let route = self.admit_route(source, use_context, groups, selections, decide)?;
        self.open_route(&route)
    }

    /// Receive a route this reader admitted earlier. Each object on it is asked
    /// again with `decide`, the source first; then its groups open and assemble as
    /// in [`Self::receive_for`], without parsing the source or decrypting any
    /// governance again.
    pub fn receive_admitted<F>(
        &self,
        route: &AdmittedRoute,
        mut decide: F,
    ) -> Result<super::DataObject>
    where
        F: FnMut(&super::AdmissionContext<'_>) -> Result<bool>,
    {
        for (admitted, _) in route.stops() {
            admitted.confirm(&mut decide)?;
        }
        self.open_route(route)
    }

    /// Open the groups each object on an admitted route supplies, and assemble them.
    /// The route already validated every group name, so they are not checked again.
    fn open_route(&self, route: &AdmittedRoute) -> Result<super::DataObject> {
        let opened = route
            .stops()
            .map(|(admitted, supplied)| self.open_selected(admitted, supplied.to_vec(), None))
            .collect::<Result<Vec<_>>>()?;
        self.assemble(route, opened)
    }

    /// Decide a strict receipt without opening anything: the same route, selection
    /// checks, and acceptances as [`Self::receive_for`]. No group key is needed.
    /// Returns the policies the received working copy would hold.
    pub fn admit_for<'a, 's, I, S, F>(
        &self,
        source: impl Into<Incoming<'a>>,
        use_context: &UseContext,
        groups: I,
        selections: impl IntoIterator<Item = &'s DatasetSelection>,
        decide: F,
    ) -> Result<Vec<Governance>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: FnMut(&super::AdmissionContext<'_>) -> Result<bool>,
    {
        self.admit_route(source, use_context, groups, selections, decide)?
            .policies()
    }

    /// Resolve the route, verify every selection, then ask each object on it, the
    /// source first. Every structural check precedes the first decision. Open a
    /// supplier's groups with its admission and pass them to [`Self::assemble`].
    pub fn admit_route<'a, 's, I, S, F>(
        &self,
        source: impl Into<Incoming<'a>>,
        use_context: &UseContext,
        groups: I,
        selections: impl IntoIterator<Item = &'s DatasetSelection>,
        mut decide: F,
    ) -> Result<AdmittedRoute>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
        F: FnMut(&super::AdmissionContext<'_>) -> Result<bool>,
    {
        let object = source.into().object()?;
        let route = Route::resolve(&object, groups)?;
        let selected = route.selections(selections)?;
        let views = route
            .stops
            .iter()
            .map(|stop| self.verified_view(stop, use_context, selected.get(stop.object.id())))
            .collect::<Result<Vec<_>>>()?;
        let admitted = views
            .into_iter()
            .zip(&route.stops)
            .map(|(view, stop)| {
                view.accept_groups(use_context.clone(), stop.accepted.clone(), &mut decide)
            })
            .collect::<Result<Vec<_>>>()?;
        let selections = selected.into_values().cloned().collect();
        Ok(AdmittedRoute::new(route, admitted, selections))
    }

    /// The working copy of groups opened on `route`. Each opened part must come
    /// from this route's own admission and hold only groups its object supplies;
    /// objects with no opened part still contribute their policies. The received
    /// object stays the only causal input, and the route's selections bind.
    pub fn assemble(
        &self,
        route: &AdmittedRoute,
        opened: Vec<OpenedObject>,
    ) -> Result<super::DataObject> {
        let mut parts: Vec<Option<OpenedObject>> = route.stops().map(|_| None).collect();
        for part in opened {
            let index = route.position(&part)?;
            if parts[index].replace(part).is_some() {
                return Err(invalid("each object on a route opens once"));
            }
        }
        let mut parts = parts
            .into_iter()
            .zip(route.stops())
            .map(|(part, (admitted, _))| match part {
                Some(part) => Ok(part),
                None => self.open_selected(admitted, Vec::new(), None),
            })
            .collect::<Result<Vec<_>>>()?
            .into_iter();
        let direct = parts
            .next()
            .ok_or_else(|| invalid("route requires a source"))?;
        let mut data = super::DataObject::from_route(direct, parts.collect())?;
        for selection in route.selections() {
            data.bind_selection(selection)?;
        }
        Ok(data)
    }

    /// The governance of one object on a receipt route, with its selection verified.
    fn verified_view(
        &self,
        stop: &Stop,
        use_context: &UseContext,
        selection: Option<&&DatasetSelection>,
    ) -> Result<GovernanceView> {
        let view = self.governance(&stop.object)?;
        if let Some(selection) = selection {
            selection.verify_source(&view, use_context, &stop.supplied)?;
        }
        Ok(view)
    }

    /// Start a reader with no group material.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a cipher capable of opening the named group.
    pub fn with_group(mut self, name: &str, cipher: Arc<dyn GroupCipher>) -> Result<Self> {
        validate_group(name)?;
        self.groups.entry(name.to_owned()).or_default().push(cipher);
        // A changed capability snapshot must obtain a new strict acceptance.
        self.clear_governance_cache();
        self.identity = Arc::new(());
        Ok(self)
    }

    /// Add the governance group's index key. Bound data groups need it to derive
    /// the governance hash key from the decrypted governance and manifest.
    pub fn with_governance_index_key(self, index_key: &[u8]) -> Result<Self> {
        self.with_group_index_key(GOVERNANCE_GROUP, index_key)
    }

    /// Add a group's index key. Opening that group then recomputes each field hash
    /// from the opened value and refuses a value that differs. Without it, opened
    /// fields are checked by name only: an unlock needs no index key.
    pub fn with_group_index_key(self, name: &str, index_key: &[u8]) -> Result<Self> {
        self.with_group_index(name, crate::indexing::build_hmac_template(index_key)?)
    }

    /// One index key per group, so a field hash or a governance hash key is never
    /// ambiguous about the key that made it.
    pub(crate) fn with_group_index(mut self, name: &str, index: Hmac<Sha256>) -> Result<Self> {
        validate_group(name)?;
        if self.indexes.insert(name.to_owned(), index).is_some() {
            return Err(invalid(format!(
                "reader already holds an index key for {name:?}"
            )));
        }
        self.clear_governance_cache();
        self.identity = Arc::new(());
        Ok(self)
    }

    /// Open only the contract, retaining every business group as ciphertext.
    pub fn governance(&self, object: &GovernedObject) -> Result<GovernanceView> {
        self.access.check_writer(object.writer())?;
        let (governance, governance_digest) = match &self.cache {
            Some(cache) => cache.open(
                object,
                self.indexes.contains_key(GOVERNANCE_GROUP),
                |policy| self.verify_governance(object, policy),
            )?,
            None => self.verify_governance(object, None)?.0,
        };
        Ok(GovernanceView {
            object: object.clone(),
            governance,
            origin: Arc::clone(&self.origin),
            reader_identity: Arc::clone(&self.identity),
            governance_digest,
        })
    }

    fn verify_governance(
        &self,
        object: &GovernedObject,
        policy: Option<&Governance>,
    ) -> Result<(CachedGovernance, usize)> {
        let aad = object.binding.aad(GOVERNANCE_GROUP, Input::Governance)?;
        let (body, bytes) = self.open_group(object, GOVERNANCE_GROUP, &aad, policy)?;
        let governance_digest = Some(binding::digest(&bytes));
        let governance = Governance::from_body(string_field(&object.marker, "governed_by")?, body)?;
        governance.policies()?;
        governance.source_references()?;
        governance.dataset_bindings()?;
        if governance.policy_ref() != string_field(&object.marker, "policy")? {
            return Err(invalid(
                "opened policy must match its authenticated AAD reference",
            ));
        }
        Ok(((Arc::new(governance), governance_digest), bytes.len()))
    }

    /// Open precisely the named business groups after application admission.
    /// Every requested group must open; other ciphertext is retained unchanged.
    pub fn open<I, S>(&self, admitted: &AdmittedObject, groups: I) -> Result<OpenedObject>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.open_selected(
            admitted,
            selected_groups(&admitted.view.object, groups)?,
            None,
        )
    }

    /// Open bound data groups under a governance hash key supplied by the caller,
    /// such as the key a model passed back to its decrypt tool. A key other than
    /// the one the writer bound fails decryption, and nothing changes.
    pub fn open_with_hash_key<I, S>(
        &self,
        admitted: &AdmittedObject,
        groups: I,
        hash_key: &str,
    ) -> Result<OpenedObject>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let selected = selected_groups(&admitted.view.object, groups)?;
        self.open_selected(admitted, selected, Some(hash_key))
    }

    /// The governance hash key of a bound object, derived from the governance and
    /// manifest bytes this reader decrypts. It names one object's exact governance.
    pub fn governance_hash_key(&self, view: &GovernanceView) -> Result<String> {
        self.access.check_writer(view.object.writer())?;
        Keys::new(self, view, None).hash_key()
    }

    /// Open `selected`, group names already validated against the admitted object.
    fn open_selected(
        &self,
        admitted: &AdmittedObject,
        selected: Vec<String>,
        supplied: Option<&str>,
    ) -> Result<OpenedObject> {
        self.access.check_writer(admitted.view.object.writer())?;
        self.check_admission(admitted, &selected)?;
        let mut keys = Keys::new(self, &admitted.view, supplied);
        if supplied.is_some() && admitted.view.object.bound() {
            // A supplied key must name this governance whatever groups open, the
            // manifest alone included.
            keys.hash_key()?;
        }
        let mut plaintext = BTreeMap::new();
        for name in selected {
            let fields = keys.open(&name)?;
            plaintext.insert(name, Value::Object(fields));
        }
        let opened = OpenedObject {
            admitted: admitted.clone(),
            groups: plaintext,
        };
        #[cfg(feature = "fs")]
        if let Some(codec) = &self.codec {
            codec.opened(&opened, self.indexes.get(GOVERNANCE_GROUP))?;
        }
        self.access.check()?;
        Ok(opened)
    }

    fn check_admission(&self, admitted: &AdmittedObject, selected: &[String]) -> Result<()> {
        let view = &admitted.view;
        if !Arc::ptr_eq(&self.origin, &view.origin)
            || (admitted.strict.is_some() && !Arc::ptr_eq(&self.identity, &view.reader_identity))
        {
            return Err(invalid("admission belongs to a different reader context"));
        }
        let Some(accepted) = &admitted.strict else {
            return Ok(());
        };
        if selected
            .iter()
            .any(|name| accepted.groups.binary_search(name).is_err())
        {
            return Err(invalid(
                "opening cannot expand the strictly accepted business groups",
            ));
        }
        Ok(())
    }

    /// Decrypt one group under `aad`, returning its fields and its exact plaintext bytes.
    #[cfg(feature = "fs")]
    fn decode_group(
        &self,
        object: &GovernedObject,
        name: &str,
        block: &crate::sealed_object::GroupBlock,
        cipher: &dyn GroupCipher,
        bytes: Vec<u8>,
    ) -> Result<super::compression::DecodedGroup> {
        if !super::compression::Codec::is_frame(&bytes) {
            return Ok((bytes, None));
        }
        let fallback;
        let codec = if let Some(codec) = &self.codec {
            codec
        } else {
            fallback = super::compression::Codec::create(false, None)?;
            &fallback
        };
        codec.decode(
            name,
            string_field(&object.marker, "governed_by")?,
            &bytes,
            block,
            cipher,
            self.indexes.get(GOVERNANCE_GROUP),
        )
    }

    #[cfg(feature = "fs")]
    fn open_split(
        &self,
        parts: &super::split::Parts<'_>,
        aad: &[u8],
        rule_context: &[u8],
        prior: Option<&Governance>,
    ) -> Result<(Map<String, Value>, Vec<u8>)> {
        let fallback;
        let codec = if let Some(codec) = &self.codec {
            codec
        } else {
            fallback = super::compression::Codec::create(false, None)?;
            &fallback
        };
        parts.open(codec, aad, rule_context, prior, |bytes, context| {
            let mut last = Error::NotEntitled {
                group: GOVERNANCE_GROUP.to_owned(),
            };
            for cipher in self.groups.get(GOVERNANCE_GROUP).into_iter().flatten() {
                if cipher.kind() != "btn" {
                    continue;
                }
                match cipher.decrypt_with_aad(bytes, context) {
                    Ok(plain) => return Ok(plain),
                    Err(Error::NotEntitled { .. } | Error::NotAPublisher { .. }) => continue,
                    Err(reason) => last = reason,
                }
            }
            Err(last)
        })
    }

    fn decrypt(
        &self,
        object: &GovernedObject,
        name: &str,
        aad: &[u8],
    ) -> Result<(Map<String, Value>, Vec<u8>)> {
        self.open_group(object, name, aad, None)
    }

    fn open_group(
        &self,
        object: &GovernedObject,
        name: &str,
        aad: &[u8],
        policy: Option<&Governance>,
    ) -> Result<(Map<String, Value>, Vec<u8>)> {
        let block = object
            .groups
            .get(name)
            .ok_or_else(|| invalid(format!("object has no group {name:?}")))?;
        #[cfg(feature = "fs")]
        if name == GOVERNANCE_GROUP {
            if let Some(parts) = super::split::Parts::parse(&block.ciphertext)? {
                let binding = object.binding.as_ref();
                let (fields, bytes) =
                    self.open_split(&parts, aad, &binding.rule_context()?, policy)?;
                check_field_names(&fields, block)?;
                if let Some(index) = self.indexes.get(name) {
                    verify_field_hashes(index, &fields, block, policy)?;
                }
                return Ok((fields, bytes));
            }
        }
        #[cfg(not(feature = "fs"))]
        if name == GOVERNANCE_GROUP && block.ciphertext.starts_with(b"\x89TNS\x01") {
            return Err(Error::NotImplemented(
                "split governance requires the fs feature",
            ));
        }
        self.open_inline(object, name, block, aad, policy)
    }

    fn open_inline(
        &self,
        object: &GovernedObject,
        name: &str,
        block: &GroupBlock,
        aad: &[u8],
        policy: Option<&Governance>,
    ) -> Result<(Map<String, Value>, Vec<u8>)> {
        let mut cipher_error = None;
        for cipher in self.groups.get(name).into_iter().flatten() {
            let bytes = match cipher.decrypt_with_aad(&block.ciphertext, aad) {
                Ok(bytes) => bytes,
                Err(Error::NotEntitled { .. } | Error::NotAPublisher { .. }) => continue,
                Err(error) => {
                    cipher_error = Some(error);
                    continue;
                }
            };
            #[cfg(feature = "fs")]
            let (bytes, restored) =
                self.decode_group(object, name, block, cipher.as_ref(), bytes)?;
            #[cfg(not(feature = "fs"))]
            let restored: Option<Map<String, Value>> = {
                if name == GOVERNANCE_GROUP && bytes.starts_with(b"\x89TNG\x01") {
                    return Err(Error::NotImplemented(
                        "compressed governance requires the fs feature",
                    ));
                }
                None
            };
            let fields = if let Some(fields) = restored {
                check_field_names(&fields, block)?;
                fields
            } else {
                decrypted_fields(&bytes, block, object.bound())?
            };
            if let Some(index) = self.indexes.get(name) {
                verify_field_hashes(index, &fields, block, policy)?;
            }
            return Ok((fields, bytes));
        }
        Err(cipher_error.unwrap_or_else(|| Error::NotEntitled {
            group: name.to_owned(),
        }))
    }
}

/// Parse decrypted group bytes. A bound object's digests cover these exact bytes,
/// so they must also be the one canonical encoding of what they say.
fn decrypted_fields(bytes: &[u8], block: &GroupBlock, bound: bool) -> Result<Map<String, Value>> {
    let source =
        std::str::from_utf8(bytes).map_err(|_| invalid("opened group must be UTF-8 JSON"))?;
    let value = parse_json(source)?;
    if bound && canonical_bytes(&value)? != bytes {
        return Err(invalid("a bound group's plaintext must be canonical JSON"));
    }
    let Value::Object(fields) = value else {
        return Err(invalid("opened group must be a JSON object"));
    };
    check_field_names(&fields, block)?;
    Ok(fields)
}

fn check_field_names(fields: &Map<String, Value>, block: &GroupBlock) -> Result<()> {
    if fields.len() != block.field_hashes.len()
        || !fields.keys().all(|f| block.field_hashes.contains_key(f))
    {
        return Err(invalid(
            "opened fields must match the group's signed field names",
        ));
    }
    Ok(())
}

/// Reuse a rule commitment only for the exact value verified under this reader's
/// index key. Lineage, revision bindings and extensions always get fresh checks.
fn verify_field_hashes(
    index: &Hmac<Sha256>,
    fields: &Map<String, Value>,
    block: &GroupBlock,
    policy: Option<&Governance>,
) -> Result<()> {
    for (field, value) in fields {
        if let Some(rules) = policy {
            if crate::agents_policy::REQUIRED_FIELDS.contains(&field.as_str()) {
                let cached = super::policy::string_field(rules.fields(), field)?;
                let actual = super::policy::string_field(fields, field)?;
                if !bool::from(actual.as_bytes().ct_eq(cached.as_bytes())) {
                    return Err(invalid("opened rule differs from its verified commitment"));
                }
                continue;
            }
        }
        let recomputed = crate::indexing::index_token_with_template(index, field, value)?;
        let signed = &block.field_hashes[field];
        if !bool::from(recomputed.as_bytes().ct_eq(signed.as_bytes())) {
            return Err(invalid(format!(
                "opened {field:?} does not match its signed field hash"
            )));
        }
    }
    Ok(())
}
