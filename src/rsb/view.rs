use std::collections::{HashMap, HashSet};
use std::io::Cursor;

use rsb_archive::{Rsb, RsbHeader, RsgProfile, RsgRecord};

use crate::{PacketPatchRecord, PatchError, Result};

use super::{PatchProfile, invalid};

const SUPPORTED_RSB_VERSION: u32 = 4;
const CLIENT_END_ALIGNMENT: u64 = 2048;

pub(super) struct ArchiveView {
    pub metadata_len: usize,
    pub packets: Vec<RsgRecord>,
    pub header: RsbHeader,
    pub packet_data_end: u64,
    physical_order: Vec<usize>,
}

impl ArchiveView {
    pub fn parse(data: &[u8], context: &'static str) -> Result<Self> {
        let mut archive = Rsb::open(Cursor::new(data))?;
        if archive.header.version != SUPPORTED_RSB_VERSION {
            return Err(PatchError::UnsupportedRsbVersion {
                context,
                actual: archive.header.version,
            });
        }
        let metadata_len = archive.header.validated_metadata_len(data.len() as u64)?;
        let packets = archive.read_rsg_info()?;
        let mut physical_order: Vec<_> = (0..packets.len()).collect();
        physical_order.sort_unstable_by_key(|&i| (packets[i].rsg_offset, i));
        let mut packet_data_end = metadata_len as u64;
        let mut names = HashSet::with_capacity(packets.len());
        for &row in &physical_order {
            let packet = &packets[row];
            if !names.insert(packet.name.as_str()) {
                return Err(invalid(format!(
                    "{context} RSB contains duplicate packet name {}",
                    packet.name
                )));
            }
            let offset = u64::from(packet.rsg_offset);
            if offset < packet_data_end || packet.rsg_length == 0 {
                return Err(invalid(format!(
                    "{context} RSG {} has an empty or overlapping range at {offset}",
                    packet.name
                )));
            }
            packet_data_end = offset + u64::from(packet.rsg_length);
        }
        Ok(Self {
            metadata_len,
            packets,
            header: archive.header,
            packet_data_end,
            physical_order,
        })
    }

    pub fn source(data: &[u8]) -> Result<Self> {
        let view = Self::parse(data, "source")?;
        if view.packet_data_end > data.len() as u64 {
            return Err(invalid("source RSG range extends past the archive"));
        }
        Ok(view)
    }

    /// Twinning raw rebuilds offsets in table order. All other writers append
    /// records at their physical positions without modifying the target table.
    pub fn write_order(&self, profile: PatchProfile) -> Result<Vec<usize>> {
        if profile == PatchProfile::TwinningRaw {
            return Ok((0..self.packets.len()).collect());
        }
        let mut next = self.metadata_len as u64;
        for &index in &self.physical_order {
            let row = &self.packets[index];
            if u64::from(row.rsg_offset) != next {
                return Err(invalid(format!(
                    "gap before packet {} at {}: expected contiguous offset {next}",
                    row.name, row.rsg_offset
                )));
            }
            next += u64::from(row.rsg_length);
        }
        Ok(self.physical_order.clone())
    }

    /// Only final zero padding to the client's boundary can be synthesized.
    /// Arbitrary tail data has no corresponding delta in an RSBP record.
    pub fn validate_target_size(&self, size: u64, client_limits: bool) -> Result<()> {
        let aligned = self.packet_data_end.next_multiple_of(CLIENT_END_ALIGNMENT);
        if size == aligned || (!client_limits && size == self.packet_data_end) {
            return Ok(());
        }
        Err(invalid(format!(
            "target RSB size {size} does not match packet end {} or required alignment {aligned}",
            self.packet_data_end
        )))
    }

    pub fn validate_target(&self, data: &[u8], client_limits: bool) -> Result<()> {
        self.validate_target_size(data.len() as u64, client_limits)?;
        if data[self.packet_data_end as usize..]
            .iter()
            .any(|&b| b != 0)
        {
            return Err(invalid(
                "nonzero RSB tail cannot be represented in the patch",
            ));
        }
        Ok(())
    }

    pub fn source_profile(
        &self,
        data: &[u8],
        basis: crate::PacketDeltaBasis,
    ) -> Result<RsgProfile> {
        if basis == crate::PacketDeltaBasis::TwinningRaw {
            self.raw_profile(data, None)
        } else {
            Ok(RsgProfile::default())
        }
    }

    /// Resolve the compression convention only for Twinning's expanded mode.
    pub fn raw_profile(&self, data: &[u8], inherited: Option<RsgProfile>) -> Result<RsgProfile> {
        Ok(RsgProfile::detect_known(
            &mut Cursor::new(data),
            self.header.version,
            &self.packets,
            data.len() as u64,
        )?
        .or(inherited)
        .unwrap_or_default())
    }

    pub fn target_profile(&self, source: RsgProfile) -> RsgProfile {
        RsgProfile::metadata_hint(self.header.version, &self.packets).unwrap_or(source)
    }

    /// Added packets use the empty dictionary. Copies must reference an existing row.
    pub fn source_dictionary<'b>(
        &self,
        archive: &'b [u8],
        sources: &SourcePackets<'_>,
        record: &PacketPatchRecord<'_>,
    ) -> Result<&'b [u8]> {
        let name = &record.source_lookup_name;
        match sources.lookup(name) {
            Some(row) => self.packet_bytes(archive, row),
            None if record.delta.is_some() => Ok(&[]),
            None => Err(invalid(format!("missing source for copied packet {name}"))),
        }
    }

    pub fn packet_bytes<'b>(&self, archive: &'b [u8], info: &RsgRecord) -> Result<&'b [u8]> {
        let start = info.rsg_offset as usize;
        let end = start
            .checked_add(info.rsg_length as usize)
            .ok_or_else(|| invalid("RSG range overflows usize"))?;
        archive
            .get(start..end)
            .ok_or_else(|| invalid(format!("RSG packet {} is outside the archive", info.name)))
    }
}

/// The client uses an exact byte lookup. A case-only rename may reuse the
/// original spelling only if neither directory has a competing spelling.
pub(super) struct SourcePackets<'a> {
    by_name: HashMap<&'a str, &'a RsgRecord>,
    unique_renames: HashMap<String, &'a RsgRecord>,
}

impl<'a> SourcePackets<'a> {
    pub fn new(source: &'a [RsgRecord], target: &[RsgRecord]) -> Self {
        let by_name: HashMap<_, _> = source.iter().map(|r| (r.name.as_str(), r)).collect();
        let mut unique_renames = HashMap::new();
        if target
            .iter()
            .any(|row| !by_name.contains_key(row.name.as_str()))
        {
            let mut folded = HashMap::new();
            for row in source {
                folded
                    .entry(row.name.to_ascii_lowercase())
                    .and_modify(|candidate| *candidate = None)
                    .or_insert(Some(row));
            }
            let mut target_names = HashSet::new();
            for row in target {
                let key = row.name.to_ascii_lowercase();
                if !target_names.insert(key.clone()) {
                    folded.remove(&key);
                }
            }
            for row in target {
                if !by_name.contains_key(row.name.as_str())
                    && let Some(Some(original)) = folded.get(&row.name.to_ascii_lowercase())
                {
                    unique_renames.insert(row.name.clone(), *original);
                }
            }
        }
        Self {
            by_name,
            unique_renames,
        }
    }

    fn lookup(&self, key: &str) -> Option<&'a RsgRecord> {
        self.by_name.get(key).copied()
    }

    pub fn for_target(&self, target: &str) -> Option<&'a RsgRecord> {
        self.lookup(target)
            .or_else(|| self.unique_renames.get(target).copied())
    }

    pub fn check_record(&self, row: usize, source_name: &str, target_name: &str) -> Result<()> {
        if source_name == target_name
            || self
                .unique_renames
                .get(target_name)
                .is_some_and(|r| r.name == source_name)
        {
            return Ok(());
        }
        Err(PatchError::PacketNameMismatch {
            target_row: row,
            source_lookup_name: source_name.into(),
            target_name: target_name.into(),
        })
    }
}
