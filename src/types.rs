use std::io::{Read, Write};

use crate::{Result, container, vcdiff};

/// Complete PopCap RSBPatch container.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RsbPatch {
    /// Size of the reconstructed RSB region represented by the patch.
    pub all_after_size: u32,
    /// MD5 of the original RSB information section.
    pub before_hash: [u8; 16],
    /// Optional VCDIFF for the RSB information section.
    pub information_patch: Option<Vec<u8>>,
    /// Packet records in the target RSB order.
    pub packets: Vec<PacketPatch>,
}

impl RsbPatch {
    pub fn read<R: Read>(reader: R) -> Result<Self> {
        container::read(reader)
    }

    pub fn write<W: Write>(&self, writer: W) -> Result<()> {
        container::write(writer, self)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut output = Vec::new();
        self.write(&mut output)?;
        Ok(output)
    }

    /// Verify and patch the original RSB information section.
    pub fn apply_information(&self, before: &[u8]) -> Result<Vec<u8>> {
        crate::verify_hash("RSB information section", before, self.before_hash)?;
        match &self.information_patch {
            Some(patch) => vcdiff::decode(before, patch),
            None => Ok(before.to_vec()),
        }
    }
}

/// One fixed-size packet descriptor and its optional VCDIFF payload.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PacketPatch {
    pub name: String,
    /// MD5 of the original packet. Newly introduced packets use the MD5 of an
    /// empty source buffer.
    pub before_hash: [u8; 16],
    pub patch: Option<Vec<u8>>,
}

impl PacketPatch {
    /// Verify and patch an original packet.
    pub fn apply(&self, before: &[u8]) -> Result<Vec<u8>> {
        crate::verify_hash(format!("packet {}", self.name), before, self.before_hash)?;
        match &self.patch {
            Some(patch) => vcdiff::decode(before, patch),
            None => Ok(before.to_vec()),
        }
    }
}
