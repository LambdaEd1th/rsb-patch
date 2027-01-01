mod apply;
mod china;
mod create;
mod detect;
mod options;
mod packet;
mod raw_packet;
mod view;

pub use options::{PacketDeltaBasis, PatchApplyOptions, PatchCreateOptions, PatchProfile};

use crate::PatchError;

pub(super) fn invalid(message: impl Into<String>) -> PatchError {
    PatchError::InvalidArchive(message.into())
}
