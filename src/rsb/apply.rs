use std::borrow::Cow;

use crate::{PatchError, Result, RsbPatch, delta, verify_hash};

use super::{
    ArchiveDecodeOptions, PacketPatchMode, invalid, raw_packet, view::ArchiveView,
    view::index_packets,
};

impl RsbPatch {
    /// Apply an RSBP patch to an RSB v4 archive and reconstruct the target archive.
    pub fn apply_to_archive(
        &self,
        before: &[u8],
        options: ArchiveDecodeOptions,
    ) -> Result<Vec<u8>> {
        let before_archive = ArchiveView::parse(before, "source")?;
        let target_information = delta::apply(
            "RSB information section",
            before_archive.information,
            self.before_hash,
            self.information_patch.as_deref(),
            options.vcdiff,
        )?;
        let mut target_archive = ArchiveView::parse(&target_information, "patched target")?;
        if self.packets.len() != target_archive.packets.len() {
            return Err(PatchError::PacketCountMismatch {
                patch: self.packets.len(),
                target: target_archive.packets.len(),
            });
        }
        let source_profile = before_archive.profile(before, options.packet_mode, None)?;
        let target_profile = target_archive.target_profile(source_profile);
        let before_by_name = index_packets(&before_archive.packets)?;
        let capacity = match options.packet_mode {
            PacketPatchMode::Stored => usize::try_from(self.all_after_size)
                .map_err(|_| invalid("target RSB size does not fit in memory"))?,
            PacketPatchMode::Raw => target_information.len(),
        };
        let mut output = Vec::with_capacity(capacity);
        output.extend_from_slice(&target_information);

        for (index, (packet_patch, target_info)) in self
            .packets
            .iter()
            .zip(target_archive.packets.iter_mut())
            .enumerate()
        {
            if !packet_patch.name.eq_ignore_ascii_case(&target_info.name) {
                return Err(PatchError::PacketNameMismatch {
                    index,
                    patch: packet_patch.name.clone(),
                    target: target_info.name.clone(),
                });
            }
            let source_stored = before_by_name
                .get(packet_patch.name.as_str())
                .map_or(Ok(&[][..]), |record| {
                    before_archive.packet_bytes(before, record)
                })?;
            let source = raw_packet::delta_input(source_stored, source_profile)?;
            let reused = packet_patch.patch.is_none() && source_profile == target_profile;
            let stored = if reused {
                // Hash the requested representation even when no VCDIFF is needed.
                // Preserve the source frame, compression level and padding verbatim.
                verify_hash(
                    format!("packet {}", packet_patch.name),
                    &source,
                    packet_patch.before_hash,
                )?;
                Cow::Borrowed(source_stored)
            } else {
                let reconstructed = packet_patch.apply_with_options(&source, options.vcdiff)?;
                Cow::Owned(match target_profile {
                    Some(profile) => raw_packet::compress(&reconstructed, profile)?,
                    None => reconstructed,
                })
            };

            if options.packet_mode == PacketPatchMode::Stored {
                validate_stored_size(&packet_patch.name, stored.len(), target_info.rsg_length)?;
            } else {
                target_info.rsg_offset = u32::try_from(output.len())
                    .map_err(|_| invalid("rebuilt RSB offset exceeds u32"))?;
                target_info.rsg_length = u32::try_from(stored.len())
                    .map_err(|_| invalid("rebuilt RSG size exceeds u32"))?;
                let metadata = &mut output[..target_information.len()];
                if reused {
                    // The target table already describes this exact packet. Preserve
                    // reserved pool capacity even if an earlier packet moved it.
                    target_archive
                        .header
                        .update_packet_range(metadata, index, target_info)?;
                } else {
                    let header = rsb_archive::RsgHeader::read_from(&mut stored.as_ref())?;
                    target_archive.header.update_packet_metadata(
                        metadata,
                        index,
                        target_info,
                        &header,
                        // The target can reserve a larger slot for a sibling packet.
                        rsb_archive::PoolSizing::GrowOnly,
                    )?;
                }
            }
            output.extend_from_slice(&stored);
        }

        if options.packet_mode == PacketPatchMode::Stored && output.len() != capacity {
            return Err(invalid(format!(
                "reconstructed RSB has {} bytes, patch declares {capacity}",
                output.len()
            )));
        }
        Ok(output)
    }
}

fn validate_stored_size(name: &str, actual: usize, expected: u32) -> Result<()> {
    let expected = usize::try_from(expected)
        .map_err(|_| invalid("target RSG length does not fit in memory"))?;
    if actual != expected {
        return Err(invalid(format!(
            "packet {name} reconstructed to {actual} bytes, target metadata declares {expected}"
        )));
    }
    Ok(())
}
