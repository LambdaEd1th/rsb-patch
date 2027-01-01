#![doc = include_str!("../README.md")]

mod delta;
mod error;
mod hash;
#[cfg(feature = "rsb")]
mod rsb;
mod rsbp;
pub mod vcdiff;

pub use error::{PatchError, Result};
pub use hash::{md5_hash, verify_hash};
#[cfg(feature = "rsb")]
pub use rsb::{PacketDeltaBasis, PatchApplyOptions, PatchCreateOptions, PatchProfile};
pub use rsbp::{PacketPatchRecord, PatchHeaderLayout, PatchReadLimits, RsbPatch};

/// Semantic RSBPatch FourCC.
pub const RSB_PATCH_MAGIC: u32 = u32::from_be_bytes(*b"RSBP");
/// Little-endian bytes on disk.
pub const RSB_PATCH_MAGIC_BYTES: [u8; 4] = RSB_PATCH_MAGIC.to_le_bytes();
/// Format version shared by both layouts.
pub const RSB_PATCH_VERSION: u32 = 1;
/// Fixed record length before an optional VCDIFF payload.
pub const RSB_PATCH_PACKET_RECORD_SIZE: usize = 0x98;
