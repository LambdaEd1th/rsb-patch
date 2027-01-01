//! Resolve a packed patch from its source dictionaries, without applying deltas.
use crate::{PatchError, PatchHeaderLayout, PatchProfile, Result, RsbPatch, md5_hash, verify_hash};

use super::{
    raw_packet,
    view::{ArchiveView, SourcePackets},
};

impl RsbPatch<'_> {
    /// Verify the source metadata and find the first dictionary that identifies
    /// the profile. Full application still checks every packet, including copies.
    /// Identical dictionaries or exclusively new packets need a manual choice.
    pub fn detect_profile(&self, source: &[u8]) -> Result<PatchProfile> {
        let view = self.verified_source(source)?;
        self.detect_from_source(source, &view)
    }

    pub(super) fn verified_source(&self, source: &[u8]) -> Result<ArchiveView> {
        let view = ArchiveView::source(source)?;
        verify_hash(
            "RSB metadata",
            &source[..view.metadata_len],
            self.source_metadata_md5,
        )?;
        Ok(view)
    }

    pub(super) fn detect_from_source(
        &self,
        source: &[u8],
        view: &ArchiveView,
    ) -> Result<PatchProfile> {
        if self.header_layout == PatchHeaderLayout::Aligned56 {
            return Ok(PatchProfile::China);
        }

        let sources = SourcePackets::new(&view.packets, &[]);
        let mut compression = None;
        for record in &self.records {
            let name = &record.source_lookup_name;
            let stored = view.source_dictionary(source, &sources, record)?;
            if stored.is_empty() {
                verify_hash(format!("packet {name}"), stored, record.source_md5)?;
                continue;
            }
            let stored_matches = md5_hash(stored) == record.source_md5;
            // A different expanded length proves the byte sequences differ.
            // Avoid inflating large textures for the common international case.
            if stored_matches && raw_packet::expanded_len(stored)? != stored.len() {
                return Ok(PatchProfile::International);
            }
            let profile = match compression {
                Some(profile) => profile,
                None => *compression.insert(view.raw_profile(source, None)?),
            };
            let raw = raw_packet::expand_packet(stored, profile)?;
            if stored_matches {
                if raw != stored {
                    return Ok(PatchProfile::International);
                }
            } else {
                verify_hash(format!("packet {name}"), &raw, record.source_md5)?;
                return Ok(PatchProfile::TwinningRaw);
            }
        }
        Err(PatchError::AmbiguousProfile)
    }
}
