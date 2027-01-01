use std::io;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum PatchError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid RSBPatch magic: expected RSBP (little-endian bytes PBSR), got {actual:02X?}")]
    InvalidMagic { actual: [u8; 4] },
    #[error("unsupported RSBPatch version: expected {expected}, got {actual}")]
    UnsupportedVersion { expected: u32, actual: u32 },
    #[error("ambiguous RSBP header, select the producer's layout explicitly")]
    AmbiguousHeaderLayout,
    #[cfg(feature = "rsb")]
    #[error(
        "source packets cannot distinguish International from Twinning Raw. Select a profile explicitly"
    )]
    AmbiguousProfile,
    #[error("the packed RSBP header cannot hold alignment bytes")]
    UnexpectedAlignmentBytes,
    #[error("invalid constant field {field}: expected {expected}, got {actual}")]
    InvalidConstant {
        field: &'static str,
        expected: u32,
        actual: u32,
    },
    #[error("invalid boolean flag {field}: expected 0 or 1, got {actual}")]
    InvalidFlag { field: &'static str, actual: u32 },
    #[error("{field} flag and payload size are inconsistent")]
    InconsistentDeltaState { field: &'static str },
    #[error("packet name character {0:?} cannot be represented as one byte")]
    InvalidPacketNameCharacter(char),
    #[error("packet name contains an embedded NUL byte")]
    PacketNameContainsNul,
    #[error("packet name is too long: {length} bytes, maximum is 128")]
    PacketNameTooLong { length: usize },
    #[error("{field} does not fit the RSBPatch u32 field: {value}")]
    ValueOverflow { field: &'static str, value: usize },
    #[error("unexpected trailing data after RSBPatch packets: {bytes} bytes")]
    TrailingData { bytes: usize },
    #[error("RSBPatch {field} exceeds the configured limit: {actual} > {limit}")]
    ContainerLimitExceeded {
        field: &'static str,
        limit: usize,
        actual: usize,
    },
    #[error("MD5 mismatch for {context}: expected {expected}, got {actual}")]
    HashMismatch {
        context: String,
        expected: String,
        actual: String,
    },
    #[error("invalid VCDIFF data: {0}")]
    InvalidVcdiff(String),
    #[error("unsupported VCDIFF feature: {0}")]
    UnsupportedVcdiff(String),
    #[error("decoded output would exceed the configured limit of {limit} bytes")]
    OutputLimitExceeded { limit: usize },
    #[cfg(feature = "rsb")]
    #[error("RSB archive error: {0}")]
    RsbArchive(#[from] rsb_archive::RsbError),
    #[cfg(feature = "rsb")]
    #[error("{context} RSB version must be 4 for RSBPatch, found {actual}")]
    UnsupportedRsbVersion { context: &'static str, actual: u32 },
    #[cfg(feature = "rsb")]
    #[error("packet name {name:?} needs a NUL terminator for iOS (127 bytes maximum)")]
    MissingNameTerminator { name: String },
    #[cfg(feature = "rsb")]
    #[error("RSBP layout {actual:?} does not match the selected profile (expected {expected:?})")]
    ProfileLayoutMismatch {
        expected: crate::PatchHeaderLayout,
        actual: crate::PatchHeaderLayout,
    },
    #[cfg(feature = "rsb")]
    #[error("target RSB exceeds the configured archive limit: {actual} > {limit}")]
    ArchiveLimitExceeded { actual: u64, limit: usize },
    #[cfg(feature = "rsb")]
    #[error(
        "texture in packet {name} needs {required} compressed bytes, but its slot holds {capacity}"
    )]
    TextureSlotTooSmall {
        name: String,
        required: usize,
        capacity: usize,
    },
    #[cfg(feature = "rsb")]
    #[error("RSBPatch packet count mismatch: patch has {patch}, target metadata has {target}")]
    PacketCountMismatch { patch: usize, target: usize },
    #[cfg(feature = "rsb")]
    #[error(
        "source lookup {source_lookup_name:?} does not match target row {target_row} ({target_name:?})"
    )]
    PacketNameMismatch {
        target_row: usize,
        source_lookup_name: String,
        target_name: String,
    },
    #[cfg(feature = "rsb")]
    #[error("invalid RSBPatch archive operation: {0}")]
    InvalidArchive(String),
}

pub type Result<T> = std::result::Result<T, PatchError>;
