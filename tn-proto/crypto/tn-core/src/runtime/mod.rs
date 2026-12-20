//! Configured identities, governed objects, registers and workflows.
use std::sync::Arc;
use crate::cipher::GroupCipher;

mod cipher_build;
mod material;
mod object_registers;
mod objects;
mod session;

pub use objects::Objects;
pub use session::{Publication, ReleasePlan, Session, Workflow};
pub use object_registers::ObjectRegisters;

struct GroupState {
    cipher: Arc<dyn GroupCipher>,
    hmac_template: hmac::Hmac<sha2::Sha256>,
}
