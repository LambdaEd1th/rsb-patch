mod apply;
mod create;
mod options;
mod raw_packet;
mod view;

pub use options::{ArchiveDecodeOptions, ArchiveEncodeOptions, PacketPatchMode};

use crate::PatchError;

pub(super) fn invalid(message: impl Into<String>) -> PatchError {
    PatchError::InvalidArchive(message.into())
}
