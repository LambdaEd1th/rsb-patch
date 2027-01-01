use std::borrow::Cow;
use std::io::Cursor;

use byteorder::{ByteOrder, LittleEndian};
use rsb_archive::{
    RSG_DATA_ALIGNMENT, RsgCodec, RsgHeader, RsgPart, RsgProfile, compress_rsg_zlib,
    compress_rsg_zstd,
};

use crate::Result;

use super::invalid;

const SUPPORTED_RSG_VERSION: u32 = 4;
const INFORMATION_SIZE_FIELD_OFFSET: usize = 20;
const GENERAL_OFFSET_FIELD: usize = 24;
const GENERAL_STORED_SIZE_FIELD: usize = 28;
const TEXTURE_OFFSET_FIELD: usize = 40;
const TEXTURE_STORED_SIZE_FIELD: usize = 44;

pub(super) fn repack_packet(raw: &[u8], profile: RsgProfile) -> Result<Vec<u8>> {
    let header = read_header(raw, profile)?;
    let information_size = usize::try_from(header.information_size)
        .map_err(|_| invalid("RSG information size does not fit in memory"))?;
    let general_size = usize::try_from(header.general_decoded_size)
        .map_err(|_| invalid("general section size does not fit in memory"))?;
    let texture_size = usize::try_from(header.texture_decoded_size)
        .map_err(|_| invalid("texture section size does not fit in memory"))?;
    let general_raw_offset = aligned(information_size)?;
    let texture_raw_offset = aligned(
        general_raw_offset
            .checked_add(general_size)
            .ok_or_else(|| invalid("raw general range overflows usize"))?,
    )?;
    let general = checked_range(raw, general_raw_offset, general_size, "raw general")?;
    let texture = checked_range(raw, texture_raw_offset, texture_size, "raw texture")?;

    let mut output = raw
        .get(..information_size)
        .ok_or_else(|| invalid("raw RSG information section is truncated"))?
        .to_vec();
    align(&mut output)?;
    let general_offset =
        u32::try_from(output.len()).map_err(|_| invalid("general section offset exceeds u32"))?;
    let general_stored = stored_section(&header, RsgPart::General, general)?;
    let general_stored_size = u32::try_from(general_stored.len())
        .map_err(|_| invalid("general stored size exceeds u32"))?;
    output.extend_from_slice(&general_stored);

    let texture_offset =
        u32::try_from(output.len()).map_err(|_| invalid("texture section offset exceeds u32"))?;
    let texture_stored = stored_section(&header, RsgPart::Texture, texture)?;
    let texture_stored_size = u32::try_from(texture_stored.len())
        .map_err(|_| invalid("texture stored size exceeds u32"))?;
    output.extend_from_slice(&texture_stored);

    LittleEndian::write_u32(
        &mut output[INFORMATION_SIZE_FIELD_OFFSET..],
        header.information_size,
    );
    LittleEndian::write_u32(&mut output[GENERAL_OFFSET_FIELD..], general_offset);
    LittleEndian::write_u32(
        &mut output[GENERAL_STORED_SIZE_FIELD..],
        general_stored_size,
    );
    LittleEndian::write_u32(&mut output[TEXTURE_OFFSET_FIELD..], texture_offset);
    LittleEndian::write_u32(
        &mut output[TEXTURE_STORED_SIZE_FIELD..],
        texture_stored_size,
    );
    Ok(output)
}

fn stored_section<'a>(header: &RsgHeader, part: RsgPart, data: &'a [u8]) -> Result<Cow<'a, [u8]>> {
    let codec = header.section(part).codec;
    if !part.has_storage(codec, data.len()) {
        return Ok(Cow::Borrowed(data));
    }
    Ok(match codec {
        RsgCodec::Raw => Cow::Borrowed(data),
        RsgCodec::Zlib => Cow::Owned(compress_rsg_zlib(data)?),
        RsgCodec::Zstd => Cow::Owned(compress_rsg_zstd(data)?),
    })
}

pub(super) fn expanded_len(packet: &[u8]) -> Result<usize> {
    let header = RsgHeader::read_from(&mut &packet[..])?;
    [
        header.information_size,
        header.general_decoded_size,
        header.texture_decoded_size,
    ]
    .into_iter()
    .try_fold(0usize, |size, part| {
        size.checked_add(aligned(part as usize)?)
            .ok_or_else(|| invalid("raw RSG length overflows usize"))
    })
}

pub(super) fn expand_packet(packet: &[u8], profile: RsgProfile) -> Result<Vec<u8>> {
    let header = read_header(packet, profile)?;
    let information_size = usize::try_from(header.information_size)
        .map_err(|_| invalid("RSG information size does not fit in memory"))?;
    let mut output = packet
        .get(..information_size)
        .ok_or_else(|| invalid("RSG information section is truncated"))?
        .to_vec();
    align(&mut output)?;
    for part in [RsgPart::General, RsgPart::Texture] {
        output.extend_from_slice(&header.section(part).from_packet(packet)?);
        align(&mut output)?;
    }
    Ok(output)
}

fn read_header(packet: &[u8], profile: RsgProfile) -> Result<RsgHeader> {
    let header = RsgHeader::read_from(&mut Cursor::new(packet))?;
    if header.version != SUPPORTED_RSG_VERSION {
        return Err(invalid(format!(
            "raw packet mode requires RSG version {SUPPORTED_RSG_VERSION}, found {}",
            header.version
        )));
    }
    if (header.information_size as usize) < RsgHeader::PARSED_PREFIX_SIZE {
        return Err(invalid(
            "RSG information section is shorter than its header",
        ));
    }
    Ok(header.with_profile(profile)?)
}

fn checked_range<'a>(data: &'a [u8], offset: usize, size: usize, name: &str) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(size)
        .ok_or_else(|| invalid(format!("{name} range overflows usize")))?;
    data.get(offset..end)
        .ok_or_else(|| invalid(format!("{name} section is truncated")))
}

fn aligned(length: usize) -> Result<usize> {
    if length == 0 {
        return Ok(0);
    }
    length
        .checked_add(RSG_DATA_ALIGNMENT - 1)
        .map(|value| value / RSG_DATA_ALIGNMENT * RSG_DATA_ALIGNMENT)
        .ok_or_else(|| invalid("RSG alignment overflows usize"))
}

fn align(output: &mut Vec<u8>) -> Result<()> {
    output.resize(aligned(output.len())?, 0);
    Ok(())
}
