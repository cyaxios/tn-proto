//! Device and group key configuration for governed sessions.

use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Expand environment variables in the configuration before parsing YAML.
/// Recognized syntax:
///
/// * `${NAME}` — required; returns `Err(Error::ConfigEnvVarMissing)` when unset.
/// * `${NAME:-default}` — falls back to `default` (which may be empty).
/// * `$${literal}` — escape; emits the literal `${literal}` after substitution.
///
/// Variable names match `[A-Za-z_][A-Za-z0-9_]*`. No recursive expansion.
///
/// # Errors
///
/// Returns `Error::ConfigEnvVarMissing` when a `${VAR}` reference has no
/// default and the env var is not set, or `Error::ConfigEnvVarMalformed`
/// when the syntax is invalid (no closing brace, bad variable name).
pub fn substitute_env_vars(text: &str, source_path: &Path) -> Result<String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(offset) = rest.find('$') {
        out.push_str(&rest[..offset]);
        rest = &rest[offset..];
        if let Some(body) = rest.strip_prefix("${") {
            let at = text.len() - rest.len();
            let close = body.find('}').ok_or_else(|| Error::ConfigEnvVarMalformed {
                token: rest.chars().take(32).collect(),
                path: source_path.into(),
                line: line_of(text, at),
            })?;
            let token = &rest[..close + 3];
            out.push_str(&expand_variable(token, source_path, || line_of(text, at))?);
            rest = &body[close + 1..];
        } else {
            out.push('$');
            rest = rest.strip_prefix("$$").unwrap_or(&rest[1..]);
        }
    }
    out.push_str(rest);
    Ok(out)
}

fn expand_variable(token: &str, path: &Path, line: impl Fn() -> usize) -> Result<String> {
    let body = &token[2..token.len() - 1];
    let (name, default) = body
        .split_once(":-")
        .map_or((body, None), |(k, v)| (k, Some(v)));
    if !is_valid_var_name(name) {
        return Err(Error::ConfigEnvVarMalformed {
            token: token.into(),
            path: path.into(),
            line: line(),
        });
    }
    std::env::var(name).or_else(|_| {
        default
            .map(str::to_owned)
            .ok_or_else(|| Error::ConfigEnvVarMissing {
                var: name.into(),
                path: path.into(),
                line: line(),
            })
    })
}

fn is_valid_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn line_of(text: &str, offset: usize) -> usize {
    text[..offset.min(text.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

/// Top-level ceremony metadata.
#[derive(Debug, Clone, Deserialize)]
pub struct Ceremony {
    /// Ceremony identifier (e.g. `cer_abc123`).
    pub id: String,
}

fn default_private() -> String {
    "private".into()
}

/// Keystore location.
#[derive(Debug, Clone, Deserialize)]
pub struct Keystore {
    /// Path to the keystore directory (relative to yaml dir or absolute).
    pub path: String,
}

/// Publisher device identity.
#[derive(Debug, Clone, Deserialize)]
pub struct Device {
    /// `did:key:z…` of this party's device key.
    pub device_identity: String,
}

/// Recipient specification inside a group.
#[derive(Debug, Clone, Deserialize)]
pub struct GroupRecipient {
    /// Recipient device identifier.
    #[serde(alias = "did")]
    pub recipient_identity: String,
    /// JWE X25519 public key as standard base64.
    #[serde(default)]
    pub pub_b64: Option<String>,
}

/// Per-group cipher configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct GroupSpec {
    /// `"private"` or `"public"`.
    #[serde(default = "default_private")]
    pub policy: String,
    /// Cipher name for this group.
    pub cipher: String,
    /// Declared recipients (used at ceremony setup; run-time cipher loads its own state files).
    #[serde(default)]
    pub recipients: Vec<GroupRecipient>,
    /// Incremented when keys rotate; feeds into HKDF info for index-key derivation.
    #[serde(default)]
    pub index_epoch: u64,
}

/// Receiver-local writer trust configured for secure reads.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Trust {
    /// Canonical Ed25519 writer identities.
    #[serde(default)]
    pub writers: Vec<String>,
}

/// Output location checked by TN-Llama for overlap with input key material.
#[derive(Debug, Clone, Deserialize)]
pub struct Logs {
    /// Absolute path or a path relative to the declaring configuration.
    pub path: String,
}

impl Default for Logs {
    fn default() -> Self {
        Self {
            path: "./.tn/logs/tn.ndjson".into(),
        }
    }
}

/// Root of the parsed tn.yaml.
#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Ceremony metadata.
    pub ceremony: Ceremony,
    /// Directory containing the device seed and group keys.
    pub keystore: Keystore,
    /// Output path used for state separation checks.
    #[serde(default)]
    pub logs: Logs,
    /// Expected device identity.
    pub device: Device,
    /// Groups indexed by name.
    pub groups: BTreeMap<String, GroupSpec>,
    /// A nonempty list restricts receipt to these validated signing identities.
    #[serde(default)]
    pub trust: Trust,
}

/// Validate group names and configured writer identities.
pub fn parse(yaml: &str) -> Result<Config> {
    let cfg: Config = serde_yml::from_str(yaml).map_err(|e| Error::Yaml(e.to_string()))?;
    for gname in cfg.groups.keys() {
        if gname.starts_with("tn.") && gname != "tn.agents" {
            return Err(Error::ReservedGroupName {
                name: gname.clone(),
            });
        }
    }
    let mut seen_writers = BTreeSet::new();
    for did in &cfg.trust.writers {
        crate::trust::parse_ed25519_did_key(did).map_err(|_| {
            Error::InvalidConfig(format!(
                "trusted writer must be a canonical Ed25519 did:key; got {did:?}"
            ))
        })?;
        if !seen_writers.insert(did.clone()) {
            return Err(Error::InvalidConfig(format!(
                "duplicate trust.writers entry {did:?}"
            )));
        }
    }
    Ok(cfg)
}

const PARENT_OWNED_KEYS: &[&str] = &["device", "keystore", "groups", "trust"];
const MAX_EXTENDS_DEPTH: usize = 8;

fn absolutize_path_str(p: &str, base: &Path) -> String {
    let joined = crate::pathutil::resolve(base, Path::new(p));
    normalize_path(&joined).to_string_lossy().into_owned()
}

/// Resolve path components without requiring the target to exist.
fn normalize_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let mut out: Vec<Component<'_>> = Vec::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                // Pop the last *normal* component if any, else keep `..`
                // (covers paths that ascend above the prefix — rare in
                // our merger but harmless).
                match out.last() {
                    Some(Component::Normal(_)) => {
                        out.pop();
                    }
                    _ => out.push(c),
                }
            }
            other => out.push(other),
        }
    }
    let mut buf = PathBuf::new();
    for c in out {
        buf.push(c.as_os_str());
    }
    buf
}

fn absolutize_parent_doc(parent_doc: &mut serde_yml::Mapping, parent_dir: &Path) {
    for key in ["keystore", "logs"] {
        if let Some(serde_yml::Value::Mapping(section)) = parent_doc.get_mut(key) {
            if let Some(serde_yml::Value::String(path)) = section.get_mut("path") {
                *path = absolutize_path_str(path, parent_dir);
            }
        }
    }
}

fn merge_parent_into_child(
    parent: serde_yml::Mapping,
    child: &serde_yml::Mapping,
) -> serde_yml::Mapping {
    let mut merged = parent;
    for (key, child_val) in child {
        let Some(key_s) = key.as_str() else { continue };
        if key_s == "extends" {
            continue;
        }
        if PARENT_OWNED_KEYS.contains(&key_s) {
            // Parent owns it: if parent set the key, child is dropped.
            // If parent omitted it, child fills in.
            if merged.contains_key(key) {
                continue;
            }
            merged.insert(key.clone(), child_val.clone());
            continue;
        }
        if key_s == "ceremony" {
            let mut base: serde_yml::Mapping = match merged.remove("ceremony") {
                Some(serde_yml::Value::Mapping(m)) => m,
                _ => serde_yml::Mapping::new(),
            };
            if let serde_yml::Value::Mapping(child_cer) = child_val {
                for (ck, cv) in child_cer {
                    base.insert(ck.clone(), cv.clone());
                }
            }
            merged.insert(
                serde_yml::Value::String("ceremony".into()),
                serde_yml::Value::Mapping(base),
            );
            continue;
        }
        // Default: child wins outright.
        merged.insert(key.clone(), child_val.clone());
    }
    merged.remove("extends");
    merged
}

/// Recursive extends walker. `yaml_path` is the current yaml being
/// processed; `doc` is its already-parsed mapping (env-var-expanded);
/// `storage` is the I/O backend for reading parent yamls. Returns the
/// fully merged mapping with `extends:` removed.
fn resolve_extends_value(
    yaml_path: &Path,
    doc: serde_yml::Mapping,
    seen: &mut Vec<PathBuf>,
    depth: usize,
    storage: &dyn crate::storage::Storage,
) -> Result<serde_yml::Mapping> {
    let extends_v = match doc.get("extends") {
        Some(v) => v.clone(),
        None => return Ok(doc),
    };
    if depth >= MAX_EXTENDS_DEPTH {
        return Err(Error::InvalidConfig(format!(
            "{}: extends chain exceeds maximum depth {} (likely a cycle)",
            yaml_path.display(),
            MAX_EXTENDS_DEPTH,
        )));
    }
    let extends_str = match extends_v {
        serde_yml::Value::String(s) => s,
        other => {
            return Err(Error::InvalidConfig(format!(
                "{}: extends must be a string path (got {:?})",
                yaml_path.display(),
                other,
            )));
        }
    };
    let parent_dir = yaml_path.parent().unwrap_or(Path::new("."));
    let parent_path = parent_dir.join(&extends_str);
    let parent_doc = load_parent(yaml_path, &parent_path, seen, storage)?;
    seen.push(yaml_path.to_path_buf());
    let mut parent_resolved =
        resolve_extends_value(&parent_path, parent_doc, seen, depth + 1, storage)?;
    seen.pop();

    // Absolutize parent's relative paths against parent's directory
    // before merging into the child's coordinate system.
    let parent_dir_abs = parent_path.parent().unwrap_or(Path::new("."));
    absolutize_parent_doc(&mut parent_resolved, parent_dir_abs);

    Ok(merge_parent_into_child(parent_resolved, &doc))
}

fn load_parent(
    yaml_path: &Path,
    parent_path: &Path,
    seen: &[PathBuf],
    storage: &dyn crate::storage::Storage,
) -> Result<serde_yml::Mapping> {
    if seen.iter().any(|p| paths_equal(p, parent_path)) {
        return Err(Error::InvalidConfig(format!(
            "{}: extends cycle detected (parent {} already in chain). \
             extends: chains cannot loop back on themselves.",
            yaml_path.display(),
            parent_path.display(),
        )));
    }
    if !storage.exists(parent_path) {
        return Err(Error::InvalidConfig(format!(
            "{}: extends target {} does not exist",
            yaml_path.display(),
            parent_path.display(),
        )));
    }
    let parent_bytes = storage.read_bytes(parent_path).map_err(Error::Io)?;
    let parent_text = std::str::from_utf8(&parent_bytes).map_err(|e| {
        Error::InvalidConfig(format!(
            "{}: extends target {} is not valid UTF-8: {}",
            yaml_path.display(),
            parent_path.display(),
            e,
        ))
    })?;
    let parent_expanded = substitute_env_vars(parent_text, parent_path)?;
    let parent_value: serde_yml::Value = serde_yml::from_str(&parent_expanded)
        .map_err(|e| Error::Yaml(format!("{}: {e}", parent_path.display())))?;
    let serde_yml::Value::Mapping(parent_doc) = parent_value else {
        return Err(Error::InvalidConfig(format!(
            "{}: expected top-level mapping",
            parent_path.display(),
        )));
    };
    Ok(parent_doc)
}

/// Loose path equality good enough for cycle detection. We compare the
/// `Path::components()` view so trivial differences like trailing
/// separators don't fool the check. We do *not* canonicalize (no
/// filesystem dependency, no symlink resolution) — that's intentional:
/// the depth limit catches symlink loops we'd miss here.
fn paths_equal(a: &Path, b: &Path) -> bool {
    let acomp: Vec<_> = a.components().collect();
    let bcomp: Vec<_> = b.components().collect();
    acomp == bcomp
}

/// Load inherited configuration relative to the file declaring each path.
pub fn parse_with_extends(
    yaml_str: &str,
    yaml_path: &Path,
    storage: &dyn crate::storage::Storage,
) -> Result<Config> {
    let value: serde_yml::Value =
        serde_yml::from_str(yaml_str).map_err(|e| Error::Yaml(e.to_string()))?;
    let serde_yml::Value::Mapping(doc) = value else {
        return Err(Error::InvalidConfig(format!(
            "{}: expected top-level mapping",
            yaml_path.display(),
        )));
    };
    let merged = if doc.contains_key("extends") {
        let mut seen: Vec<PathBuf> = Vec::new();
        resolve_extends_value(yaml_path, doc, &mut seen, 0, storage)?
    } else {
        doc
    };
    let merged_str = serde_yml::to_string(&serde_yml::Value::Mapping(merged))
        .map_err(|e| Error::Yaml(e.to_string()))?;
    parse(&merged_str)
}

/// Read a YAML configuration file, expanding environment variables and parent files.
#[cfg(feature = "fs")]
pub fn load(path: &Path) -> Result<Config> {
    let s = std::fs::read_to_string(path)?;
    let expanded = substitute_env_vars(&s, path)?;
    let storage = crate::storage::FsStorage::new();
    parse_with_extends(&expanded, path, &storage)
}
