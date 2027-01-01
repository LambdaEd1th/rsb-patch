use crate::{PacketPatchRecord, PatchCreateOptions, Result, RsbPatch, delta, md5_hash};

use super::{
    PacketDeltaBasis, china, invalid,
    view::{ArchiveView, SourcePackets},
};

impl RsbPatch<'static> {
    /// Build a patch in physical write order for a fixed-layout target.
    pub fn create(source: &[u8], target: &[u8], options: PatchCreateOptions) -> Result<Self> {
        let source_view = ArchiveView::source(source)?;
        let target_view = ArchiveView::parse(target, "target")?;
        let profile = options.profile;
        let order = target_view.write_order(profile)?;
        target_view.validate_target(target, profile.uses_client_limits(options.strict))?;
        let basis = profile.packet_delta_basis();
        let source_rsg = source_view.source_profile(source, basis)?;
        let target_rsg = if basis == PacketDeltaBasis::TwinningRaw {
            target_view.raw_profile(target, Some(source_rsg))?
        } else {
            source_rsg
        };
        let inferred = target_view.target_profile(source_rsg);
        let sources = SourcePackets::new(&source_view.packets, &target_view.packets);
        let (source_metadata_md5, metadata_delta) = delta::create(
            &source[..source_view.metadata_len],
            &target[..target_view.metadata_len],
            options,
        )?;
        let mut records = Vec::with_capacity(order.len());
        for row in order {
            let target_info = &target_view.packets[row];
            let original = sources.for_target(&target_info.name);
            let name = original.map_or(&target_info.name, |r| &r.name);
            profile.validate_name(name, options.strict)?;
            let source_stored =
                original.map_or(Ok(&[][..]), |r| source_view.packet_bytes(source, r))?;
            let target_stored = target_view.packet_bytes(target, target_info)?;
            if basis == PacketDeltaBasis::TwinningRaw
                && inferred != target_rsg
                && rsb_archive::RsgHeader::read_from(&mut &target_stored[..])?.flags == 2
            {
                return Err(invalid(
                    "raw patch cannot distinguish the target's RSG compression profile. Choose International",
                ));
            }
            let (source_md5, delta) = if source_stored == target_stored && source_rsg == target_rsg
            {
                // A China copy keeps the original frame. Twinning Raw hashes
                // the expanded packet even for a record with no payload.
                let digest = if basis == PacketDeltaBasis::TwinningRaw {
                    md5_hash(&basis.input(source_stored, source_rsg)?)
                } else {
                    md5_hash(source_stored)
                };
                (digest, None)
            } else {
                let source_input = basis.input(source_stored, source_rsg)?;
                let target_input = basis.input(target_stored, target_rsg)?;
                if basis == PacketDeltaBasis::ChinaTexture && source_input != target_input {
                    china::compressed_texture(name, &target_input, target_stored.len())?;
                }
                delta::create(&source_input, &target_input, options)?
            };
            records.push(PacketPatchRecord {
                source_lookup_name: name.clone(),
                source_md5,
                delta: delta.map(Into::into),
            });
        }
        Ok(Self {
            header_layout: profile.header_layout(),
            alignment_bytes: [0; 8],
            declared_target_size: target.len() as u64,
            source_metadata_md5,
            metadata_delta: metadata_delta.map(Into::into),
            records,
        })
    }
}
