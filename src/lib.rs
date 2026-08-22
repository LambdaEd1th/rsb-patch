//! Reader and writer for PopCap RSBPatch (`PBSR`) containers.
//!
//! The crate also contains a pure Rust VCDIFF implementation that decodes
//! both RFC 3284 sectioned windows and the interleaved `S` extension emitted
//! by open-vcdiff and Twinning.

mod container;
mod error;
mod types;
pub mod vcdiff;

pub use container::{md5_hash, verify_hash};
pub use error::{PatchError, Result};
pub use types::{PacketPatch, RsbPatch};

/// On-disk magic bytes used by an RSBPatch file.
pub const RSB_PATCH_MAGIC: [u8; 4] = *b"PBSR";

/// Supported RSBPatch format version.
pub const RSB_PATCH_VERSION: u32 = 1;

/// Fixed package header size, including magic and version.
pub const RSB_PATCH_HEADER_SIZE: usize = 0x30;

/// Fixed packet record size before its optional VCDIFF payload.
pub const RSB_PATCH_PACKET_RECORD_SIZE: usize = 0x98;
