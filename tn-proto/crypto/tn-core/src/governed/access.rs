use crate::{Error, Result};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

/// The permissions held by a reader, writer and all their snapshots.
#[derive(Clone, Default)]
pub(crate) struct Access {
    revoked: Arc<AtomicBool>,
    writers: Arc<[String]>,
}

impl Access {
    #[cfg(feature = "fs")]
    pub(crate) fn trusted(writers: Vec<String>) -> Self {
        Self {
            writers: writers.into(),
            ..Self::default()
        }
    }

    pub(crate) fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
    }

    pub(crate) fn check(&self) -> Result<()> {
        if self.revoked.load(Ordering::Acquire) {
            return Err(Error::AccessDenied("group assignment has been revoked"));
        }
        Ok(())
    }

    pub(crate) fn check_writer(&self, did: &str) -> Result<()> {
        self.check()?;
        if !self.writers.is_empty() && !self.writers.iter().any(|writer| writer == did) {
            return Err(Error::AccessDenied(
                "writer is outside the configured trust list",
            ));
        }
        Ok(())
    }
}
