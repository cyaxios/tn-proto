//! Read configuration, policies and key material from storage.
use std::io;
use std::path::{Path, PathBuf};

/// Read access for a configured session.
pub trait Storage: Send + Sync {
    /// Read one file.
    fn read_bytes(&self, path: &Path) -> io::Result<Vec<u8>>;
    /// Check whether a path exists.
    fn exists(&self, path: &Path) -> bool;
    /// Enumerate immediate children of a directory.
    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>>;
}

/// Local filesystem access.
#[derive(Default)]
pub struct FsStorage;

impl FsStorage {
    /// Create a filesystem reader.
    pub fn new() -> Self {
        Self
    }
}

impl Storage for FsStorage {
    fn read_bytes(&self, path: &Path) -> io::Result<Vec<u8>> {
        std::fs::read(path)
    }
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }
    fn list(&self, dir: &Path) -> io::Result<Vec<PathBuf>> {
        std::fs::read_dir(dir)?
            .map(|entry| entry.map(|item| item.path()))
            .collect()
    }
}
