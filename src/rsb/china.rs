//! PvZ2 China iOS transforms texture data without moving any target range.
use std::borrow::Cow;

use rsb_archive::{DEFAULT_ZSTD_LEVEL, RSG_DATA_ALIGNMENT, RsgHeader, RsgProfile};
use zlib_historic::{Level, Params};

use super::invalid;
use crate::{PatchError, Result};

struct TextureSlot {
    prefix: usize,
    stored: usize,
    decoded: usize,
    zstd: bool,
}

impl TextureSlot {
    fn read(packet: &[u8]) -> Result<Option<Self>> {
        let h = RsgHeader::read_from(&mut &packet[..])?;
        if h.version != 4
            || (h.information_size as usize) < RsgHeader::PARSED_PREFIX_SIZE
            || h.information_size as usize > packet.len()
        {
            return Err(invalid("invalid China RSG v4 information prefix"));
        }
        if !matches!(h.flags, 1 | 2) || h.texture_decoded_size == 0 {
            return Ok(None);
        }
        let h = h.with_profile(RsgProfile::China)?;
        let prefix = h
            .information_size
            .checked_add(h.general_decoded_size)
            .ok_or_else(|| invalid("China RSG texture offset overflows u32"))?;
        if h.texture_offset != prefix
            || h.texture_stored_size == 0
            || (h.general_decoded_size != 0 && h.general_offset != h.information_size)
        {
            return Err(invalid(
                "China RSG texture must follow the original information and general data",
            ));
        }
        Ok(Some(Self {
            prefix: prefix as usize,
            stored: h.texture_stored_size as usize,
            decoded: h.texture_decoded_size as usize,
            zstd: h.flags == 2,
        }))
    }

    fn check_extent(&self, stored_len: usize) -> Result<()> {
        if self.prefix.checked_add(self.stored) != Some(stored_len) {
            return Err(invalid(
                "China RSG texture slot does not match the stored packet range",
            ));
        }
        Ok(())
    }
}

/// Keep the header and all general bytes verbatim, including a file that
/// happens to be a compressed stream itself.
pub(super) fn expand(packet: &[u8]) -> Result<Cow<'_, [u8]>> {
    if packet.is_empty() {
        return Ok(Cow::Borrowed(packet));
    }
    let Some(slot) = TextureSlot::read(packet)? else {
        return Ok(Cow::Borrowed(packet));
    };
    slot.check_extent(packet.len())?;
    let length = slot
        .prefix
        .checked_add(slot.decoded)
        .filter(|&n| n <= i32::MAX as usize)
        .ok_or_else(|| invalid("expanded China packet exceeds the VCDIFF address space"))?;
    let texture = if slot.zstd {
        rsb_archive::decompress_rsg_zstd(&packet[slot.prefix..], slot.decoded as u32)?
    } else {
        rsb_archive::decompress_zlib_exact(&packet[slot.prefix..], slot.decoded)?
    };
    let mut expanded = Vec::new();
    expanded
        .try_reserve_exact(length)
        .map_err(|_| invalid("cannot allocate expanded China RSG"))?;
    expanded.extend_from_slice(&packet[..slot.prefix]);
    expanded.extend_from_slice(&texture);
    Ok(Cow::Owned(expanded))
}

/// Run the same capacity check on creation and application. The decoder is
/// not free to relocate the next packet or to edit the target RSB header.
pub(super) fn compressed_texture(
    name: &str,
    expanded: &[u8],
    stored_len: usize,
) -> Result<Option<(usize, Vec<u8>)>> {
    let Some(slot) = TextureSlot::read(expanded)? else {
        return Ok(None);
    };
    slot.check_extent(stored_len)?;
    if slot.prefix.checked_add(slot.decoded) != Some(expanded.len()) {
        return Err(invalid(format!(
            "incorrect expanded texture length for {name}"
        )));
    }
    let data = &expanded[slot.prefix..];
    let compressed = if slot.zstd {
        zstd_native::compress(data, DEFAULT_ZSTD_LEVEL).map_err(|e| {
            invalid(format!(
                "could not compress Zstandard texture in {name}: {e}"
            ))
        })?
    } else {
        // The client requests stock zlib's default compression. Level 6
        // through a different encoder can cross a 4 KiB capacity boundary.
        zlib_historic::deflate(data, &Params::zlib(Level::L6))
            .map_err(|e| invalid(format!("could not compress zlib texture in {name}: {e}")))?
    };
    if compressed.len() > slot.stored {
        return Err(PatchError::TextureSlotTooSmall {
            name: name.into(),
            required: compressed.len(),
            capacity: slot.stored,
        });
    }
    if slot.zstd && slot.stored - compressed.len() >= RSG_DATA_ALIGNMENT {
        return Err(invalid(format!(
            "Zstandard texture padding in {name} would exceed 4095 bytes"
        )));
    }
    Ok(Some((slot.prefix, compressed)))
}

pub(super) fn repack(name: &str, mut expanded: Vec<u8>, stored_len: usize) -> Result<Vec<u8>> {
    if let Some((prefix, compressed)) = compressed_texture(name, &expanded, stored_len)? {
        expanded.truncate(prefix);
        expanded
            .try_reserve(stored_len - prefix)
            .map_err(|_| invalid("cannot allocate China RSG texture slot"))?;
        expanded.extend_from_slice(&compressed);
        expanded.resize(stored_len, 0);
    }
    Ok(expanded)
}
