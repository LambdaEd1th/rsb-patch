use std::borrow::Cow;
use std::io::{Read, Write};

use byteorder::{LittleEndian, ReadBytesExt, WriteBytesExt};

use crate::{
    PacketPatchRecord, PatchError, PatchHeaderLayout, RSB_PATCH_MAGIC, RSB_PATCH_VERSION, Result,
    RsbPatch,
};

const REQUIRED_HEADER_TAG: u32 = 2;
const PACKET_NAME_SIZE: usize = 128;

/// Resource limits used while parsing an untrusted RSBP container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PatchReadLimits {
    /// Maximum number of packet records accepted from one container.
    pub max_packet_count: usize,
    /// Maximum byte length of any individual VCDIFF payload.
    pub max_delta_size: usize,
    /// Maximum combined byte length of all VCDIFF payloads.
    pub max_total_delta_size: usize,
}

impl PatchReadLimits {
    /// Construct explicit RSBP parsing limits.
    pub const fn new(
        max_packet_count: usize,
        max_delta_size: usize,
        max_total_delta_size: usize,
    ) -> Self {
        Self {
            max_packet_count,
            max_delta_size,
            max_total_delta_size,
        }
    }

    /// Limits compatible with Twinning's signed 32-bit VCDIFF output bound.
    pub const fn twinning() -> Self {
        Self::new(1_000_000, 0x7FFF_FFFF, 0x7FFF_FFFF)
    }
}

impl Default for PatchReadLimits {
    fn default() -> Self {
        Self::twinning()
    }
}

pub(super) fn detect(bytes: &[u8], limits: PatchReadLimits) -> Result<RsbPatch<'_>> {
    use PatchHeaderLayout::{Aligned56, Packed48};
    let packed = parse(bytes, Packed48, limits);
    if bytes.len() < Aligned56.encoded_len() {
        return packed;
    }
    // Padding is opaque and the high half of a 64-bit size can be nonzero.
    // Only a complete record walk with exact end-of-input proves a layout.
    match (packed, parse(bytes, Aligned56, limits)) {
        (Ok(p), Err(_)) | (Err(_), Ok(p)) => Ok(p),
        (Ok(p), Ok(a)) => match (has_delta_signatures(&p), has_delta_signatures(&a)) {
            (true, false) => Ok(p),
            (false, true) => Ok(a),
            _ => Err(PatchError::AmbiguousHeaderLayout),
        },
        (Err(p), Err(a)) => {
            // Prefer a useful limit diagnostic when the alternate layout
            // cannot account for the input at all.
            if matches!(a, PatchError::ContainerLimitExceeded { .. })
                && !matches!(p, PatchError::ContainerLimitExceeded { .. })
            {
                Err(a)
            } else {
                Err(p)
            }
        }
    }
}

fn has_delta_signatures(patch: &RsbPatch<'_>) -> bool {
    patch
        .metadata_delta
        .iter()
        .chain(patch.records.iter().filter_map(|r| r.delta.as_ref()))
        .all(|d| d.starts_with(&crate::vcdiff::MAGIC))
}

pub(super) fn parse(
    bytes: &[u8],
    layout: PatchHeaderLayout,
    limits: PatchReadLimits,
) -> Result<RsbPatch<'_>> {
    let (patch, rest) = decode(bytes, layout, limits, |input, len| {
        let (delta, rest) = input
            .split_at_checked(len)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        *input = rest;
        Ok(Cow::Borrowed(delta))
    })?;
    require_end(patch, rest.len() as u64)
}

pub(super) fn read_from(
    reader: impl Read,
    layout: PatchHeaderLayout,
    limits: PatchReadLimits,
) -> Result<RsbPatch<'static>> {
    let (patch, mut rest) = decode(reader, layout, limits, |input, len| {
        // A short reader must not allocate the length of a truncated delta.
        let mut bytes = Vec::new();
        input.take(len as u64).read_to_end(&mut bytes)?;
        if bytes.len() != len {
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        Ok(Cow::Owned(bytes))
    })?;
    require_end(patch, std::io::copy(&mut rest, &mut std::io::sink())?)
}

fn decode<'a, R: Read>(
    mut reader: R,
    header_layout: PatchHeaderLayout,
    limits: PatchReadLimits,
    payload: impl Fn(&mut R, usize) -> Result<Cow<'a, [u8]>>,
) -> Result<(RsbPatch<'a>, R)> {
    let mut magic = [0; 4];
    reader.read_exact(&mut magic)?;
    if u32::from_le_bytes(magic) != RSB_PATCH_MAGIC {
        return Err(PatchError::InvalidMagic { actual: magic });
    }
    let version = reader.read_u32::<LittleEndian>()?;
    if version != RSB_PATCH_VERSION {
        return Err(PatchError::UnsupportedVersion {
            expected: RSB_PATCH_VERSION,
            actual: version,
        });
    }
    read_constant(&mut reader, "header tag", REQUIRED_HEADER_TAG)?;
    let mut alignment_bytes = [0; 8];
    if header_layout == PatchHeaderLayout::Aligned56 {
        reader.read_exact(&mut alignment_bytes[..4])?;
    }
    let declared_target_size = reader.read_u64::<LittleEndian>()?;
    let metadata_len = reader.read_u32::<LittleEndian>()?;
    let mut source_metadata_md5 = [0; 16];
    reader.read_exact(&mut source_metadata_md5)?;
    let count = reader.read_u32::<LittleEndian>()? as usize;
    let has_metadata_delta = read_flag(&mut reader, "metadata delta")?;
    if header_layout == PatchHeaderLayout::Aligned56 {
        reader.read_exact(&mut alignment_bytes[4..])?;
    }
    enforce_limit("packet count", count, limits.max_packet_count)?;
    let mut total = 0_usize;
    let mut read_delta = |input: &mut R, field, present, size: u32| {
        validate_delta_state(field, present, size)?;
        if !present {
            return Ok(None);
        }
        let len = size as usize;
        enforce_limit("delta size", len, limits.max_delta_size)?;
        total = total
            .checked_add(len)
            .ok_or(PatchError::ContainerLimitExceeded {
                field: "total delta size",
                limit: limits.max_total_delta_size,
                actual: usize::MAX,
            })?;
        enforce_limit("total delta size", total, limits.max_total_delta_size)?;
        payload(input, len).map(Some)
    };
    let metadata_delta = read_delta(
        &mut reader,
        "metadata delta",
        has_metadata_delta,
        metadata_len,
    )?;
    let mut records = Vec::new();
    for _ in 0..count {
        let has_delta = read_flag(&mut reader, "packet delta")?;
        let delta_len = reader.read_u32::<LittleEndian>()?;
        let mut name = [0; PACKET_NAME_SIZE];
        reader.read_exact(&mut name)?;
        let source_lookup_name = name
            .into_iter()
            .take_while(|&b| b != 0)
            .map(char::from)
            .collect();
        let mut source_md5 = [0; 16];
        reader.read_exact(&mut source_md5)?;
        let delta = read_delta(&mut reader, "packet delta", has_delta, delta_len)?;
        records.push(PacketPatchRecord {
            source_lookup_name,
            source_md5,
            delta,
        });
    }
    Ok((
        RsbPatch {
            header_layout,
            alignment_bytes,
            declared_target_size,
            source_metadata_md5,
            metadata_delta,
            records,
        },
        reader,
    ))
}

fn require_end(patch: RsbPatch<'_>, trailing: u64) -> Result<RsbPatch<'_>> {
    if trailing != 0 {
        return Err(PatchError::TrailingData {
            bytes: usize::try_from(trailing).unwrap_or(usize::MAX),
        });
    }
    Ok(patch)
}

pub(super) fn write(mut writer: impl Write, patch: &RsbPatch<'_>) -> Result<()> {
    let metadata_len = optional_delta_len("metadata delta", patch.metadata_delta.as_deref())?;
    let count = u32::try_from(patch.records.len()).map_err(|_| PatchError::ValueOverflow {
        field: "packet count",
        value: patch.records.len(),
    })?;
    let aligned = patch.header_layout == PatchHeaderLayout::Aligned56;
    if !aligned && patch.alignment_bytes != [0; 8] {
        return Err(PatchError::UnexpectedAlignmentBytes);
    }
    writer.write_u32::<LittleEndian>(RSB_PATCH_MAGIC)?;
    writer.write_u32::<LittleEndian>(RSB_PATCH_VERSION)?;
    writer.write_u32::<LittleEndian>(REQUIRED_HEADER_TAG)?;
    if aligned {
        writer.write_all(&patch.alignment_bytes[..4])?;
    }
    writer.write_u64::<LittleEndian>(patch.declared_target_size)?;
    writer.write_u32::<LittleEndian>(metadata_len)?;
    writer.write_all(&patch.source_metadata_md5)?;
    writer.write_u32::<LittleEndian>(count)?;
    writer.write_u32::<LittleEndian>(u32::from(patch.metadata_delta.is_some()))?;
    if aligned {
        writer.write_all(&patch.alignment_bytes[4..])?;
    }
    if let Some(delta) = &patch.metadata_delta {
        writer.write_all(delta)?;
    }
    for record in &patch.records {
        let len = optional_delta_len("packet delta", record.delta.as_deref())?;
        let mut name = [0; PACKET_NAME_SIZE];
        for (i, ch) in record.source_lookup_name.chars().enumerate() {
            if ch == '\0' {
                return Err(PatchError::PacketNameContainsNul);
            }
            let Some(byte) = name.get_mut(i) else {
                return Err(PatchError::PacketNameTooLong {
                    length: record.source_lookup_name.chars().count(),
                });
            };
            *byte = u8::try_from(ch).map_err(|_| PatchError::InvalidPacketNameCharacter(ch))?;
        }
        writer.write_u32::<LittleEndian>(u32::from(record.delta.is_some()))?;
        writer.write_u32::<LittleEndian>(len)?;
        writer.write_all(&name)?;
        writer.write_all(&record.source_md5)?;
        if let Some(delta) = &record.delta {
            writer.write_all(delta)?;
        }
    }
    Ok(())
}

fn read_constant<R: Read>(reader: &mut R, field: &'static str, expected: u32) -> Result<()> {
    let actual = reader.read_u32::<LittleEndian>()?;
    if actual != expected {
        return Err(PatchError::InvalidConstant {
            field,
            expected,
            actual,
        });
    }
    Ok(())
}

fn read_flag<R: Read>(reader: &mut R, field: &'static str) -> Result<bool> {
    match reader.read_u32::<LittleEndian>()? {
        0 => Ok(false),
        1 => Ok(true),
        actual => Err(PatchError::InvalidFlag { field, actual }),
    }
}

fn validate_delta_state(field: &'static str, has_delta: bool, size: u32) -> Result<()> {
    if has_delta == (size == 0) {
        return Err(PatchError::InconsistentDeltaState { field });
    }
    Ok(())
}

fn enforce_limit(field: &'static str, actual: usize, limit: usize) -> Result<()> {
    if actual > limit {
        return Err(PatchError::ContainerLimitExceeded {
            field,
            limit,
            actual,
        });
    }
    Ok(())
}

fn optional_delta_len(field: &'static str, delta: Option<&[u8]>) -> Result<u32> {
    match delta {
        Some([]) => Err(PatchError::InconsistentDeltaState { field }),
        Some(bytes) => u32::try_from(bytes.len()).map_err(|_| PatchError::ValueOverflow {
            field,
            value: bytes.len(),
        }),
        None => Ok(0),
    }
}
