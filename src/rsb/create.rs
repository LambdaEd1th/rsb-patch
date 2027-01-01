use crate::{PacketPatch, Result, RsbPatch, delta};

use super::{ArchiveEncodeOptions, raw_packet, view::ArchiveView, view::index_packets};

impl RsbPatch {
    /// Create a complete RSBP patch from two RSB v4 archives.
    pub fn create(before: &[u8], after: &[u8], options: ArchiveEncodeOptions) -> Result<Self> {
        let before_archive = ArchiveView::parse(before, "source")?;
        let after_archive = ArchiveView::parse(after, "target")?;
        let source_profile = before_archive.profile(before, options.packet_mode, None)?;
        let target_profile = after_archive.profile(after, options.packet_mode, source_profile)?;
        let inferred_profile = after_archive.target_profile(source_profile);
        let before_by_name = index_packets(&before_archive.packets)?;
        let (before_hash, information_patch) = delta::create(
            before_archive.information,
            after_archive.information,
            options.vcdiff,
        )?;

        let mut packets = Vec::with_capacity(after_archive.packets.len());
        for target_info in &after_archive.packets {
            let source_stored = before_by_name
                .get(target_info.name.as_str())
                .map_or(Ok(&[][..]), |record| {
                    before_archive.packet_bytes(before, record)
                })?;
            let target_stored = after_archive.packet_bytes(after, target_info)?;
            if inferred_profile != target_profile
                && rsb_archive::RsgHeader::read_from(&mut &target_stored[..])?.flags == 2
            {
                return Err(super::invalid(
                    "raw patch cannot distinguish the target's RSG compression profile; use stored mode",
                ));
            }
            let source = raw_packet::delta_input(source_stored, source_profile)?;
            let target = raw_packet::delta_input(target_stored, target_profile)?;
            let (before_hash, patch) =
                delta::create(source.as_ref(), target.as_ref(), options.vcdiff)?;
            packets.push(PacketPatch {
                name: target_info.name.clone(),
                before_hash,
                patch,
            });
        }

        Ok(Self {
            all_after_size: after_archive.end,
            before_hash,
            information_patch,
            packets,
        })
    }
}
