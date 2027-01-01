use std::borrow::Cow;
use std::io::{Read, Write};

use crate::{Result, delta, vcdiff};

use super::{PatchReadLimits, io};

/// Layout of the fixed fields. Both variants use the same version and tag.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum PatchHeaderLayout {
    /// International iOS and Twinning. The u64 starts at byte 12.
    #[default]
    Packed48,
    /// China iOS. The u64 starts at byte 16.
    Aligned56,
}

impl PatchHeaderLayout {
    pub const fn encoded_len(self) -> usize {
        match self {
            Self::Packed48 => 48,
            Self::Aligned56 => 56,
        }
    }
}

/// A parsed container borrows the VCDIFF payloads. Created and streamed
/// containers own them. Reading the directory does not decode any delta.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RsbPatch<'a> {
    pub header_layout: PatchHeaderLayout,
    /// Bytes at 0x0c..0x10 and 0x34..0x38 of Aligned56. Zero for Packed48.
    pub alignment_bytes: [u8; 8],
    /// Length declared by the producer, independent of local allocation limits.
    pub declared_target_size: u64,
    /// MD5 of the complete source RSB information section, including any manifest.
    pub source_metadata_md5: [u8; 16],
    pub metadata_delta: Option<Cow<'a, [u8]>>,
    /// In output order, which may differ from the RSB table order.
    pub records: Vec<PacketPatchRecord<'a>>,
}

impl<'a> RsbPatch<'a> {
    /// Detect the layout and borrow the delta bytes.
    pub fn parse(bytes: &'a [u8]) -> Result<Self> {
        Self::parse_with_limits(bytes, PatchReadLimits::default())
    }

    pub fn parse_with_limits(bytes: &'a [u8], limits: PatchReadLimits) -> Result<Self> {
        io::detect(bytes, limits)
    }

    /// Select a known producer's layout explicitly, including ambiguous inputs.
    pub fn parse_with_layout(
        bytes: &'a [u8],
        layout: PatchHeaderLayout,
        limits: PatchReadLimits,
    ) -> Result<Self> {
        io::parse(bytes, layout, limits)
    }

    /// Serialize the entire container including both alignment regions.
    pub fn write(&self, writer: impl Write) -> Result<()> {
        io::write(writer, self)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        // Size the wire buffer from actual payloads, never the target archive length.
        let mut len = self
            .header_layout
            .encoded_len()
            .saturating_add(self.metadata_delta.as_ref().map_or(0, |delta| delta.len()));
        for record in &self.records {
            len = len
                .saturating_add(crate::RSB_PATCH_PACKET_RECORD_SIZE)
                .saturating_add(record.delta.as_ref().map_or(0, |delta| delta.len()));
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(len)
            .map_err(std::io::Error::other)?;
        self.write(&mut output)?;
        Ok(output)
    }

    pub fn apply_metadata(&self, source: &[u8]) -> Result<Vec<u8>> {
        self.apply_metadata_with_options(source, vcdiff::DecodeOptions::default())
    }

    pub fn apply_metadata_with_options(
        &self,
        source: &[u8],
        options: vcdiff::DecodeOptions,
    ) -> Result<Vec<u8>> {
        delta::apply(
            "RSB metadata",
            source,
            self.source_metadata_md5,
            self.metadata_delta.as_deref(),
            options,
        )
    }
}

impl RsbPatch<'static> {
    /// Read from a forward-only stream when the header layout is known.
    /// Reads each payload once, enforcing limits before allocating it.
    pub fn read_from(
        reader: impl Read,
        layout: PatchHeaderLayout,
        limits: PatchReadLimits,
    ) -> Result<Self> {
        io::read_from(reader, layout, limits)
    }
}

/// The name identifies the source packet. Target names live in the target RSB.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketPatchRecord<'a> {
    pub source_lookup_name: String,
    /// MD5 of the source representation. New packets use the empty input.
    pub source_md5: [u8; 16],
    /// None requests a copy of the source.
    pub delta: Option<Cow<'a, [u8]>>,
}

impl PacketPatchRecord<'_> {
    pub fn apply(&self, source: &[u8]) -> Result<Vec<u8>> {
        self.apply_with_options(source, vcdiff::DecodeOptions::default())
    }

    pub fn apply_with_options(
        &self,
        source: &[u8],
        options: vcdiff::DecodeOptions,
    ) -> Result<Vec<u8>> {
        delta::apply(
            format!("packet {}", self.source_lookup_name),
            source,
            self.source_md5,
            self.delta.as_deref(),
            options,
        )
    }
}
