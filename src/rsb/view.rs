use std::collections::HashMap;
use std::io::Cursor;

use rsb_archive::{Rsb, RsbHeader, RsgInfo, RsgProfile};

use crate::{PatchError, Result};

use super::{PacketPatchMode, invalid};

const SUPPORTED_RSB_VERSION: u32 = 4;

pub(super) struct ArchiveView<'a> {
    pub information: &'a [u8],
    pub packets: Vec<RsgInfo>,
    pub header: RsbHeader,
    pub end: u32,
}

impl<'a> ArchiveView<'a> {
    pub fn parse(data: &'a [u8], context: &'static str) -> Result<Self> {
        let mut archive = Rsb::open(Cursor::new(data))?;
        if archive.header.version != SUPPORTED_RSB_VERSION {
            return Err(PatchError::UnsupportedRsbVersion {
                context,
                actual: archive.header.version,
            });
        }
        let information_size = archive.header.metadata_length(data.len() as u64)?;
        let information = &data[..information_size];
        let packets = archive.read_rsg_info()?;
        let end =
            packets
                .iter()
                .try_fold(archive.header.information_section_size, |end, packet| {
                    packet
                        .rsg_offset
                        .checked_add(packet.rsg_length)
                        .map(|packet_end| end.max(packet_end))
                        .ok_or_else(|| invalid("RSG range overflows u32"))
                })?;
        Ok(Self {
            information,
            packets,
            header: archive.header,
            end,
        })
    }

    /// Stored patches leave packets opaque. Raw patches resolve the profile
    /// once, including packets with no texture marker of their own.
    pub fn profile(
        &self,
        data: &[u8],
        mode: PacketPatchMode,
        inherited: Option<RsgProfile>,
    ) -> Result<Option<RsgProfile>> {
        if mode == PacketPatchMode::Stored {
            return Ok(None);
        }
        // An edited China bundle can lose its last texture and manifest.
        // An independently verified zlib or Zstandard marker always wins.
        Ok(Some(
            RsgProfile::detect_known(
                &mut Cursor::new(data),
                self.header.version,
                &self.packets,
                data.len() as u64,
            )?
            .or(inherited)
            .unwrap_or_default(),
        ))
    }

    /// A raw RSBP has only the target table and uncompressed sections.
    /// When the table is ambiguous the source convention is inherited.
    pub fn target_profile(&self, source: Option<RsgProfile>) -> Option<RsgProfile> {
        source.map(|profile| {
            RsgProfile::metadata_hint(self.header.version, &self.packets).unwrap_or(profile)
        })
    }

    pub fn packet_bytes<'b>(&self, archive: &'b [u8], index: usize) -> Result<&'b [u8]> {
        let info = self
            .packets
            .get(index)
            .ok_or_else(|| invalid("RSG packet index is out of range"))?;
        self.packet_bytes_by_info(archive, info)
    }

    pub fn packet_bytes_by_info<'b>(&self, archive: &'b [u8], info: &RsgInfo) -> Result<&'b [u8]> {
        let start = usize::try_from(info.rsg_offset)
            .map_err(|_| invalid("RSG offset does not fit in memory"))?;
        let length = usize::try_from(info.rsg_length)
            .map_err(|_| invalid("RSG length does not fit in memory"))?;
        let end = start
            .checked_add(length)
            .ok_or_else(|| invalid("RSG range overflows usize"))?;
        archive
            .get(start..end)
            .ok_or_else(|| invalid(format!("RSG packet {} is outside the archive", info.name)))
    }
}

pub(super) fn index_packets(packets: &[RsgInfo]) -> Result<HashMap<&str, usize>> {
    let mut result = HashMap::with_capacity(packets.len());
    for (index, packet) in packets.iter().enumerate() {
        if result.insert(packet.name.as_str(), index).is_some() {
            return Err(invalid(format!(
                "RSB contains duplicate packet name {}",
                packet.name
            )));
        }
    }
    Ok(result)
}
