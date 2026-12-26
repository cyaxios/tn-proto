//! Configured identities, governed objects, registers and workflows.
use crate::cipher::GroupCipher;
use std::sync::Arc;

mod cipher_build;
mod material;
mod object_registers;
mod objects;
mod session;

pub use object_registers::ObjectRegisters;
pub use objects::Objects;
pub use session::{Publication, ReleasePlan, Session, Workflow};

struct GroupState {
    cipher: Arc<dyn GroupCipher>,
    reader: Arc<dyn GroupCipher>,
    hmac_template: hmac::Hmac<sha2::Sha256>,
}
