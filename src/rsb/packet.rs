//! Convert a stored RSG to the chosen VCDIFF dictionary and back.
use std::borrow::Cow;

use rsb_archive::RsgProfile;

use crate::{
    PacketDeltaBasis, PacketPatchRecord, PatchApplyOptions, PatchProfile, Result, md5_hash,
};

use super::{china, raw_packet};

impl PacketDeltaBasis {
    pub(super) fn input(self, packet: &[u8], profile: RsgProfile) -> Result<Cow<'_, [u8]>> {
        match self {
            Self::Stored => Ok(Cow::Borrowed(packet)),
            Self::TwinningRaw if packet.is_empty() => Ok(Cow::Borrowed(packet)),
            Self::TwinningRaw => raw_packet::expand_packet(packet, profile).map(Cow::Owned),
            Self::ChinaTexture => china::expand(packet),
        }
    }
}

impl PacketPatchRecord<'_> {
    pub(super) fn reconstruct<'b>(
        &self,
        stored: &'b [u8],
        source_profile: RsgProfile,
        target_profile: RsgProfile,
        stored_len: usize,
        profile: PatchProfile,
        options: PatchApplyOptions,
    ) -> Result<Cow<'b, [u8]>> {
        let basis = profile.packet_delta_basis();
        if basis == PacketDeltaBasis::ChinaTexture
            && self.delta.is_none()
            && md5_hash(stored) == self.source_md5
        {
            return Ok(Cow::Borrowed(stored));
        }
        let input = basis.input(stored, source_profile)?;
        if self.delta.is_none()
            && (basis != PacketDeltaBasis::TwinningRaw || source_profile == target_profile)
        {
            crate::verify_hash(
                format!("packet {}", self.source_lookup_name),
                &input,
                self.source_md5,
            )?;
            return Ok(Cow::Borrowed(stored));
        }
        let mut decode = options.decode_options(
            profile,
            input.len(),
            self.delta.as_ref().map_or(0, |d| d.len()),
        );
        if basis == PacketDeltaBasis::Stored {
            decode.max_output_size = decode.max_output_size.min(stored_len);
        }
        let output = self.apply_with_options(&input, decode)?;
        drop(input);
        Ok(Cow::Owned(match basis {
            PacketDeltaBasis::Stored => output,
            PacketDeltaBasis::TwinningRaw => raw_packet::repack_packet(&output, target_profile)?,
            PacketDeltaBasis::ChinaTexture => {
                china::repack(&self.source_lookup_name, output, stored_len)?
            }
        }))
    }
}
