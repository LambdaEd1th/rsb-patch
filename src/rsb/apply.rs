use std::borrow::Cow;

use rsb_archive::{PoolSizing, RsgHeader, RsgRecord};

use crate::{
    PacketDeltaBasis, PatchApplyOptions, PatchError, PatchProfile, Result, RsbPatch, delta,
};

use super::{
    invalid,
    view::{ArchiveView, SourcePackets},
};

impl RsbPatch<'_> {
    /// Verify and apply this patch. Fixed layouts keep the target metadata
    /// verbatim. Twinning Raw updates row offsets and its shared pool slots.
    pub fn apply_to_archive(&self, source: &[u8], options: PatchApplyOptions) -> Result<Vec<u8>> {
        self.apply_and_report_profile(source, options)
            .map(|(_, data)| data)
    }

    /// Apply once and report the actual profile alongside the reconstructed RSB.
    /// Automatic selection never retries a failed validation with weaker limits.
    pub fn apply_and_report_profile(
        &self,
        source: &[u8],
        options: PatchApplyOptions,
    ) -> Result<(PatchProfile, Vec<u8>)> {
        if let Some(profile) = options.profile
            && self.header_layout != profile.header_layout()
        {
            return Err(PatchError::ProfileLayoutMismatch {
                expected: profile.header_layout(),
                actual: self.header_layout,
            });
        }
        let declared = options.check_archive_size(self.declared_target_size)?;
        let source_view = self.verified_source(source)?;
        let profile = match options.profile {
            Some(profile) => profile,
            None => self.detect_from_source(source, &source_view)?,
        };
        let meta = &source[..source_view.metadata_len];
        let mut decode = options.decode_options(
            profile,
            meta.len(),
            self.metadata_delta.as_ref().map_or(0, |d| d.len()),
        );
        decode.max_output_size = decode.max_output_size.min(declared);
        if self.metadata_delta.is_none() && meta.len() > declared {
            return Err(invalid("source metadata exceeds the declared target size"));
        }
        let target_metadata = delta::decode(meta, self.metadata_delta.as_deref(), decode)?;
        let target_view = ArchiveView::parse(&target_metadata, "patched target")?;
        if target_metadata.len() != target_view.metadata_len {
            return Err(invalid(
                "metadata delta includes data outside the RSB information section",
            ));
        }
        if self.records.len() != target_view.packets.len() {
            return Err(PatchError::PacketCountMismatch {
                patch: self.records.len(),
                target: target_view.packets.len(),
            });
        }
        let order = target_view.write_order(profile)?;
        target_view.validate_target_size(
            self.declared_target_size,
            profile.uses_client_limits(options.strict),
        )?;
        let sources = SourcePackets::new(&source_view.packets, &target_view.packets);
        let basis = profile.packet_delta_basis();
        let source_rsg = source_view.source_profile(source, basis)?;
        let target_rsg = target_view.target_profile(source_rsg);

        // Validate names against the physical plan before decoding any packets.
        for (record, &row) in self.records.iter().zip(&order) {
            profile.validate_name(&record.source_lookup_name, options.strict)?;
            sources.check_record(
                row,
                &record.source_lookup_name,
                &target_view.packets[row].name,
            )?;
        }

        // Never reserve a declared archive size before verifying its contents.
        let mut output = target_metadata;
        for (record, row) in self.records.iter().zip(order) {
            let target = &target_view.packets[row];
            let stored = source_view.source_dictionary(source, &sources, record)?;
            let packet = record.reconstruct(
                stored,
                source_rsg,
                target_rsg,
                target.rsg_length as usize,
                profile,
                options,
            )?;
            if basis == PacketDeltaBasis::TwinningRaw {
                let mut relocated = target.clone();
                relocated.rsg_offset = u32::try_from(output.len())
                    .map_err(|_| invalid("rebuilt RSB offset exceeds u32"))?;
                relocated.rsg_length = u32::try_from(packet.len())
                    .map_err(|_| invalid("rebuilt RSG size exceeds u32"))?;
                let metadata = &mut output[..target_view.metadata_len];
                if matches!(packet, Cow::Borrowed(_)) {
                    target_view
                        .header
                        .update_packet_range(metadata, row, &relocated)?;
                } else {
                    let header = RsgHeader::read_from(&mut packet.as_ref())?;
                    target_view.header.update_packet_metadata(
                        metadata,
                        row,
                        &relocated,
                        &header,
                        PoolSizing::GrowOnly,
                    )?;
                }
            } else {
                validate_stored_layout(target, output.len(), packet.len())?;
            }

            let end = options.check_archive_size(output.len() as u64 + packet.len() as u64)?;
            if end > output.capacity() {
                let growth_limit = if basis == PacketDeltaBasis::TwinningRaw {
                    options.max_archive_size
                } else {
                    declared
                };
                let capacity = output
                    .capacity()
                    .saturating_mul(2)
                    .min(growth_limit)
                    .max(end);
                output
                    .try_reserve_exact(capacity - output.len())
                    .map_err(|_| invalid("cannot allocate reconstructed RSB"))?;
            }
            output.extend_from_slice(&packet);
        }
        if basis != PacketDeltaBasis::TwinningRaw {
            if output.len() as u64 != target_view.packet_data_end {
                return Err(invalid(
                    "reconstructed packet range differs from target metadata",
                ));
            }
            // validate_target_size admitted at most one partial alignment block.
            output
                .try_reserve_exact(declared - output.len())
                .map_err(|_| invalid("cannot allocate final RSB padding"))?;
            output.resize(declared, 0);
        }
        Ok((profile, output))
    }
}

fn validate_stored_layout(row: &RsgRecord, offset: usize, len: usize) -> Result<()> {
    if offset != row.rsg_offset as usize || len != row.rsg_length as usize {
        return Err(invalid(format!(
            "packet {} reconstructed at {offset} ({len} bytes), expected {} ({} bytes)",
            row.name, row.rsg_offset, row.rsg_length
        )));
    }
    Ok(())
}
