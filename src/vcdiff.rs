//! Pure Rust VCDIFF support used by PopCap RSBPatch files.
//!
//! Decoding accepts RFC 3284's standard sectioned representation and the
//! open-vcdiff `S` extension used by Twinning. Encoding uses that interleaved
//! representation by default.

use std::io::{Read, Write};

use crate::{PatchError, Result};

const MAGIC: [u8; 3] = [0xD6, 0xC3, 0xC4];
const STANDARD_VERSION: u8 = 0;
const EXTENDED_VERSION: u8 = b'S';
const VCD_SOURCE: u8 = 0x01;
const VCD_TARGET: u8 = 0x02;
const VCD_CHECKSUM: u8 = 0x04;
const NEAR_CACHE_SIZE: usize = 4;
const SAME_CACHE_SIZE: usize = 3 * 256;
const MINIMUM_MATCH: usize = 8;
const MAX_HASH_SLOTS: usize = 1 << 20;

/// Layout used for newly encoded delta windows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VcdiffFormat {
    /// RFC 3284's three separate data, instruction, and address sections.
    Standard,
    /// open-vcdiff's `S` extension with all three streams interleaved.
    #[default]
    Interleaved,
}

/// VCDIFF encoder configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncodeOptions {
    pub format: VcdiffFormat,
    /// Smallest source or target match represented by a COPY instruction.
    pub minimum_match: usize,
}

impl EncodeOptions {
    pub const fn standard() -> Self {
        Self {
            format: VcdiffFormat::Standard,
            minimum_match: MINIMUM_MATCH,
        }
    }

    pub const fn interleaved() -> Self {
        Self {
            format: VcdiffFormat::Interleaved,
            minimum_match: MINIMUM_MATCH,
        }
    }
}

impl Default for EncodeOptions {
    fn default() -> Self {
        Self::interleaved()
    }
}

/// Resource limit applied while decoding an untrusted delta.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeOptions {
    pub max_output_size: usize,
}

impl DecodeOptions {
    pub const fn new(max_output_size: usize) -> Self {
        Self { max_output_size }
    }
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self::new(0x7FFF_FFFF)
    }
}

/// Encode `target` relative to `source` using the Twinning-compatible
/// interleaved representation.
pub fn encode(source: &[u8], target: &[u8]) -> Result<Vec<u8>> {
    encode_with_options(source, target, EncodeOptions::default())
}

pub fn encode_with_options(
    source: &[u8],
    target: &[u8],
    options: EncodeOptions,
) -> Result<Vec<u8>> {
    if options.minimum_match < 4 {
        return Err(invalid("minimum match must be at least 4 bytes"));
    }

    let version = match options.format {
        VcdiffFormat::Standard => STANDARD_VERSION,
        VcdiffFormat::Interleaved => EXTENDED_VERSION,
    };
    let mut output = Vec::with_capacity(target.len() / 2 + 32);
    output.extend_from_slice(&MAGIC);
    output.push(version);
    output.push(0); // Hdr_Indicator: default code table, no compressor/app header.
    if target.is_empty() {
        return Ok(output);
    }

    let operations = build_operations(source, target, options.minimum_match);
    let (data, instructions, addresses) = encode_operations(&operations, options.format);

    let mut delta = Vec::new();
    write_varint(target.len(), &mut delta);
    delta.push(0); // Delta_Indicator: no secondary compression.
    write_varint(data.len(), &mut delta);
    write_varint(instructions.len(), &mut delta);
    write_varint(addresses.len(), &mut delta);
    delta.extend_from_slice(&data);
    delta.extend_from_slice(&instructions);
    delta.extend_from_slice(&addresses);

    output.push(VCD_SOURCE);
    write_varint(source.len(), &mut output);
    write_varint(0, &mut output);
    write_varint(delta.len(), &mut output);
    output.extend_from_slice(&delta);
    Ok(output)
}

/// Streaming convenience wrapper. The VCDIFF algorithm still needs each
/// complete input in memory so it can locate COPY matches.
pub fn encode_stream<R: Read, T: Read, W: Write>(
    mut source: R,
    mut target: T,
    mut output: W,
    options: EncodeOptions,
) -> Result<()> {
    let mut source_bytes = Vec::new();
    let mut target_bytes = Vec::new();
    source.read_to_end(&mut source_bytes)?;
    target.read_to_end(&mut target_bytes)?;
    output.write_all(&encode_with_options(&source_bytes, &target_bytes, options)?)?;
    Ok(())
}

/// Decode a standard or interleaved VCDIFF delta.
pub fn decode(source: &[u8], patch: &[u8]) -> Result<Vec<u8>> {
    decode_with_options(source, patch, DecodeOptions::default())
}

pub fn decode_with_options(source: &[u8], patch: &[u8], options: DecodeOptions) -> Result<Vec<u8>> {
    let mut patch = Cursor::new(patch);
    if patch.read_exact(3)? != MAGIC {
        return Err(invalid("invalid VCDIFF magic"));
    }
    let version = patch.read_u8()?;
    if !matches!(version, STANDARD_VERSION | EXTENDED_VERSION) {
        return Err(PatchError::UnsupportedVcdiff(format!(
            "version byte 0x{version:02X}"
        )));
    }
    let header_indicator = patch.read_u8()?;
    if header_indicator != 0 {
        return Err(PatchError::UnsupportedVcdiff(format!(
            "header indicator 0x{header_indicator:02X}"
        )));
    }

    let mut output = Vec::new();
    while patch.remaining() != 0 {
        let window_indicator = patch.read_u8()?;
        let allowed_flags = if version == EXTENDED_VERSION {
            VCD_SOURCE | VCD_TARGET | VCD_CHECKSUM
        } else {
            VCD_SOURCE | VCD_TARGET
        };
        if window_indicator & !allowed_flags != 0 {
            return Err(PatchError::UnsupportedVcdiff(format!(
                "window indicator 0x{window_indicator:02X}"
            )));
        }
        if window_indicator & (VCD_SOURCE | VCD_TARGET) == (VCD_SOURCE | VCD_TARGET) {
            return Err(invalid(
                "a window cannot use VCD_SOURCE and VCD_TARGET together",
            ));
        }

        let (source_length, source_position) = if window_indicator & (VCD_SOURCE | VCD_TARGET) != 0
        {
            (patch.read_varint()?, patch.read_varint()?)
        } else {
            (0, 0)
        };
        let delta_length = patch.read_varint()?;
        let mut delta = patch.take_cursor(delta_length)?;
        let target_length = delta.read_varint()?;
        let total_length = output
            .len()
            .checked_add(target_length)
            .ok_or_else(|| invalid("decoded target length overflows usize"))?;
        if total_length > options.max_output_size {
            return Err(PatchError::OutputLimitExceeded {
                limit: options.max_output_size,
            });
        }

        let delta_indicator = delta.read_u8()?;
        if delta_indicator != 0 {
            return Err(PatchError::UnsupportedVcdiff(format!(
                "delta compression indicator 0x{delta_indicator:02X}"
            )));
        }
        let data_length = delta.read_varint()?;
        let instruction_length = delta.read_varint()?;
        let address_length = delta.read_varint()?;
        let checksum = if window_indicator & VCD_CHECKSUM != 0 {
            let value = delta.read_varint()?;
            Some(u32::try_from(value).map_err(|_| invalid("Adler32 value exceeds u32"))?)
        } else {
            None
        };

        let data = delta.take(data_length)?;
        let instructions = delta.take(instruction_length)?;
        let addresses = delta.take(address_length)?;
        delta.finish("delta window")?;

        let interleaved = version == EXTENDED_VERSION && data.is_empty() && addresses.is_empty();
        let source_segment = if window_indicator & VCD_SOURCE != 0 {
            checked_segment(source, source_position, source_length, "dictionary")?
        } else if window_indicator & VCD_TARGET != 0 {
            checked_segment(&output, source_position, source_length, "decoded target")?
        } else {
            &[]
        };

        let target_window = decode_window(
            source_segment,
            target_length,
            data,
            instructions,
            addresses,
            interleaved,
        )?;
        if let Some(expected) = checksum {
            let actual = adler32(&target_window);
            if actual != expected {
                return Err(invalid(format!(
                    "Adler32 mismatch: expected {expected:08X}, got {actual:08X}"
                )));
            }
        }
        output.extend_from_slice(&target_window);
    }

    Ok(output)
}

/// Streaming convenience wrapper with a configurable output limit.
pub fn decode_stream<R: Read, P: Read, W: Write>(
    mut source: R,
    mut patch: P,
    mut output: W,
    options: DecodeOptions,
) -> Result<()> {
    let mut source_bytes = Vec::new();
    let mut patch_bytes = Vec::new();
    source.read_to_end(&mut source_bytes)?;
    patch.read_to_end(&mut patch_bytes)?;
    output.write_all(&decode_with_options(&source_bytes, &patch_bytes, options)?)?;
    Ok(())
}

#[derive(Clone, Copy, Debug)]
enum Operation<'a> {
    Add(&'a [u8]),
    Run { byte: u8, size: usize },
    Copy { address: usize, size: usize },
}

fn build_operations<'a>(
    source: &'a [u8],
    target: &'a [u8],
    minimum_match: usize,
) -> Vec<Operation<'a>> {
    let combined_size = source.len().saturating_add(target.len()).max(512);
    let slots = combined_size
        .checked_next_power_of_two()
        .unwrap_or(MAX_HASH_SLOTS)
        .clamp(512, MAX_HASH_SLOTS);
    let mut table = vec![usize::MAX; slots];
    let mask = slots - 1;

    for position in 0..=source.len().saturating_sub(4) {
        if position + 4 <= source.len() {
            table[hash4(&source[position..]) & mask] = position;
        }
    }

    let mut operations = Vec::new();
    let mut position = 0;
    let mut add_start = 0;
    while position < target.len() {
        let run_size = repeated_length(target, position);
        let copy = find_match(source, target, position, &table, mask, minimum_match);
        let selected = match copy {
            Some((address, size)) if size >= run_size && size >= minimum_match => {
                Some(Operation::Copy { address, size })
            }
            _ if run_size >= minimum_match => Some(Operation::Run {
                byte: target[position],
                size: run_size,
            }),
            _ => None,
        };

        let advance = if let Some(operation) = selected {
            if add_start < position {
                operations.push(Operation::Add(&target[add_start..position]));
            }
            let size = match operation {
                Operation::Run { size, .. } | Operation::Copy { size, .. } => size,
                Operation::Add(_) => unreachable!(),
            };
            operations.push(operation);
            add_start = position + size;
            size
        } else {
            1
        };

        let end = position + advance;
        for indexed in position..end {
            if indexed + 4 <= target.len() {
                table[hash4(&target[indexed..]) & mask] = source.len() + indexed;
            }
        }
        position = end;
    }
    if add_start < target.len() {
        operations.push(Operation::Add(&target[add_start..]));
    }
    operations
}

fn find_match(
    source: &[u8],
    target: &[u8],
    target_position: usize,
    table: &[usize],
    mask: usize,
    minimum_match: usize,
) -> Option<(usize, usize)> {
    if target_position + 4 > target.len() {
        return None;
    }
    let address = table[hash4(&target[target_position..]) & mask];
    if address == usize::MAX {
        return None;
    }

    let size = if address < source.len() {
        matching_length(&source[address..], &target[target_position..])
    } else {
        let prior_target_position = address - source.len();
        if prior_target_position >= target_position {
            return None;
        }
        matching_length(&target[prior_target_position..], &target[target_position..])
    };
    (size >= minimum_match).then_some((address, size))
}

fn encode_operations(
    operations: &[Operation<'_>],
    format: VcdiffFormat,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut data = Vec::new();
    let mut instructions = Vec::new();
    let mut addresses = Vec::new();
    for operation in operations {
        match *operation {
            Operation::Add(bytes) => {
                write_single_opcode(InstructionKind::Add, bytes.len(), &mut instructions);
                match format {
                    VcdiffFormat::Standard => data.extend_from_slice(bytes),
                    VcdiffFormat::Interleaved => instructions.extend_from_slice(bytes),
                }
            }
            Operation::Run { byte, size } => {
                write_single_opcode(InstructionKind::Run, size, &mut instructions);
                match format {
                    VcdiffFormat::Standard => data.push(byte),
                    VcdiffFormat::Interleaved => instructions.push(byte),
                }
            }
            Operation::Copy { address, size } => {
                write_single_opcode(InstructionKind::Copy(0), size, &mut instructions);
                match format {
                    VcdiffFormat::Standard => write_varint(address, &mut addresses),
                    VcdiffFormat::Interleaved => write_varint(address, &mut instructions),
                }
            }
        }
    }
    (data, instructions, addresses)
}

fn write_single_opcode(kind: InstructionKind, size: usize, instructions: &mut Vec<u8>) {
    match kind {
        InstructionKind::Run => {
            instructions.push(0);
            write_varint(size, instructions);
        }
        InstructionKind::Add if size <= 17 => instructions.push((size + 1) as u8),
        InstructionKind::Add => {
            instructions.push(1);
            write_varint(size, instructions);
        }
        InstructionKind::Copy(0) if (4..=18).contains(&size) => {
            instructions.push((16 + size) as u8);
        }
        InstructionKind::Copy(0) => {
            instructions.push(19);
            write_varint(size, instructions);
        }
        InstructionKind::Copy(_) => unreachable!("encoder only emits SELF addresses"),
    }
}

fn decode_window(
    source: &[u8],
    target_length: usize,
    data: &[u8],
    instructions: &[u8],
    addresses: &[u8],
    interleaved: bool,
) -> Result<Vec<u8>> {
    let mut sections = Sections::new(data, instructions, addresses, interleaved);
    let mut target = Vec::with_capacity(target_length);
    let mut cache = AddressCache::default();

    while target.len() < target_length {
        let opcode = sections.instructions.read_u8()?;
        for instruction in code_table(opcode) {
            let Some((kind, fixed_size)) = instruction else {
                continue;
            };
            let size = if fixed_size == 0 {
                sections.instructions.read_varint()?
            } else {
                fixed_size
            };
            if size == 0 {
                return Err(invalid("zero-sized VCDIFF instruction"));
            }
            let new_length = target
                .len()
                .checked_add(size)
                .ok_or_else(|| invalid("instruction size overflows usize"))?;
            if new_length > target_length {
                return Err(invalid("instruction exceeds target window length"));
            }

            match kind {
                InstructionKind::Add => {
                    let bytes = sections.read_data(size)?;
                    target.extend_from_slice(bytes);
                }
                InstructionKind::Run => {
                    let byte = sections.read_data(1)?[0];
                    target.resize(new_length, byte);
                }
                InstructionKind::Copy(mode) => {
                    let here = source
                        .len()
                        .checked_add(target.len())
                        .ok_or_else(|| invalid("COPY address space overflows usize"))?;
                    let encoded = sections.read_address(mode)?;
                    let address = cache.decode(mode, encoded, here)?;
                    if address >= here {
                        return Err(invalid("COPY address points beyond available data"));
                    }
                    for offset in 0..size {
                        let index = address
                            .checked_add(offset)
                            .ok_or_else(|| invalid("COPY address overflows usize"))?;
                        let byte = if index < source.len() {
                            source[index]
                        } else {
                            let target_index = index - source.len();
                            *target
                                .get(target_index)
                                .ok_or_else(|| invalid("COPY reads unavailable target data"))?
                        };
                        target.push(byte);
                    }
                }
            }
        }
    }

    sections.finish()?;
    Ok(target)
}

#[derive(Clone, Copy, Debug)]
enum InstructionKind {
    Add,
    Run,
    Copy(u8),
}

type TableInstruction = Option<(InstructionKind, usize)>;

fn code_table(opcode: u8) -> [TableInstruction; 2] {
    match opcode {
        0 => [Some((InstructionKind::Run, 0)), None],
        1..=18 => [Some((InstructionKind::Add, usize::from(opcode - 1))), None],
        19..=162 => {
            let relative = usize::from(opcode - 19);
            let mode = (relative / 16) as u8;
            let slot = relative % 16;
            let size = if slot == 0 { 0 } else { slot + 3 };
            [Some((InstructionKind::Copy(mode), size)), None]
        }
        163..=234 => {
            let relative = usize::from(opcode - 163);
            let mode = (relative / 12) as u8;
            let pair = relative % 12;
            [
                Some((InstructionKind::Add, pair / 3 + 1)),
                Some((InstructionKind::Copy(mode), pair % 3 + 4)),
            ]
        }
        235..=246 => {
            let relative = usize::from(opcode - 235);
            [
                Some((InstructionKind::Add, relative % 4 + 1)),
                Some((InstructionKind::Copy((relative / 4 + 6) as u8), 4)),
            ]
        }
        247..=255 => [
            Some((InstructionKind::Copy(opcode - 247), 4)),
            Some((InstructionKind::Add, 1)),
        ],
    }
}

struct Sections<'a> {
    data: Cursor<'a>,
    instructions: Cursor<'a>,
    addresses: Cursor<'a>,
    interleaved: bool,
}

impl<'a> Sections<'a> {
    fn new(data: &'a [u8], instructions: &'a [u8], addresses: &'a [u8], interleaved: bool) -> Self {
        Self {
            data: Cursor::new(data),
            instructions: Cursor::new(instructions),
            addresses: Cursor::new(addresses),
            interleaved,
        }
    }

    fn read_data(&mut self, size: usize) -> Result<&'a [u8]> {
        if self.interleaved {
            self.instructions.read_exact(size)
        } else {
            self.data.read_exact(size)
        }
    }

    fn read_address(&mut self, mode: u8) -> Result<usize> {
        let cursor = if self.interleaved {
            &mut self.instructions
        } else {
            &mut self.addresses
        };
        if mode >= 6 {
            Ok(usize::from(cursor.read_u8()?))
        } else {
            cursor.read_varint()
        }
    }

    fn finish(self) -> Result<()> {
        self.instructions.finish("instruction section")?;
        self.data.finish("data section")?;
        self.addresses.finish("address section")
    }
}

#[derive(Debug)]
struct AddressCache {
    near: [usize; NEAR_CACHE_SIZE],
    same: [usize; SAME_CACHE_SIZE],
    next_near: usize,
}

impl Default for AddressCache {
    fn default() -> Self {
        Self {
            near: [0; NEAR_CACHE_SIZE],
            same: [0; SAME_CACHE_SIZE],
            next_near: 0,
        }
    }
}

impl AddressCache {
    fn decode(&mut self, mode: u8, encoded: usize, here: usize) -> Result<usize> {
        let address = match mode {
            0 => encoded,
            1 => here
                .checked_sub(encoded)
                .ok_or_else(|| invalid("HERE address underflow"))?,
            2..=5 => self.near[usize::from(mode - 2)]
                .checked_add(encoded)
                .ok_or_else(|| invalid("NEAR address overflow"))?,
            6..=8 => self.same[usize::from(mode - 6) * 256 + encoded],
            _ => return Err(invalid(format!("invalid COPY mode {mode}"))),
        };
        self.near[self.next_near] = address;
        self.next_near = (self.next_near + 1) % NEAR_CACHE_SIZE;
        self.same[address % SAME_CACHE_SIZE] = address;
        Ok(address)
    }
}

#[derive(Clone, Copy)]
struct Cursor<'a> {
    data: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    fn remaining(self) -> usize {
        self.data.len() - self.position
    }

    fn read_u8(&mut self) -> Result<u8> {
        let byte = *self
            .data
            .get(self.position)
            .ok_or_else(|| invalid("unexpected end of VCDIFF data"))?;
        self.position += 1;
        Ok(byte)
    }

    fn read_exact(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(size)
            .ok_or_else(|| invalid("section length overflows usize"))?;
        let bytes = self
            .data
            .get(self.position..end)
            .ok_or_else(|| invalid("unexpected end of VCDIFF data"))?;
        self.position = end;
        Ok(bytes)
    }

    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        self.read_exact(size)
    }

    fn take_cursor(&mut self, size: usize) -> Result<Self> {
        Ok(Self::new(self.take(size)?))
    }

    fn read_varint(&mut self) -> Result<usize> {
        let mut value = 0_usize;
        for _ in 0..10 {
            let byte = self.read_u8()?;
            if value > (usize::MAX >> 7) {
                return Err(invalid("VCDIFF varint overflows usize"));
            }
            value = (value << 7) | usize::from(byte & 0x7F);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        Err(invalid("VCDIFF varint is too long"))
    }

    fn finish(self, section: &str) -> Result<()> {
        if self.remaining() != 0 {
            return Err(invalid(format!(
                "{section} has {} unconsumed bytes",
                self.remaining()
            )));
        }
        Ok(())
    }
}

fn write_varint(mut value: usize, output: &mut Vec<u8>) {
    let mut bytes = [0_u8; 10];
    let mut index = bytes.len() - 1;
    bytes[index] = (value & 0x7F) as u8;
    value >>= 7;
    while value != 0 {
        index -= 1;
        bytes[index] = ((value & 0x7F) as u8) | 0x80;
        value >>= 7;
    }
    output.extend_from_slice(&bytes[index..]);
}

fn checked_segment<'a>(
    data: &'a [u8],
    position: usize,
    length: usize,
    name: &str,
) -> Result<&'a [u8]> {
    let end = position
        .checked_add(length)
        .ok_or_else(|| invalid(format!("{name} segment overflows usize")))?;
    data.get(position..end)
        .ok_or_else(|| invalid(format!("{name} segment is out of bounds")))
}

fn hash4(data: &[u8]) -> usize {
    let value = u32::from_le_bytes(data[..4].try_into().expect("hash input has four bytes"));
    (value.wrapping_mul(0x9E37_79B1) ^ value.rotate_left(13)) as usize
}

fn matching_length(left: &[u8], right: &[u8]) -> usize {
    left.iter()
        .zip(right)
        .take_while(|(left, right)| left == right)
        .count()
}

fn repeated_length(data: &[u8], position: usize) -> usize {
    let byte = data[position];
    data[position..]
        .iter()
        .take_while(|candidate| **candidate == byte)
        .count()
}

fn adler32(data: &[u8]) -> u32 {
    const MODULUS: u32 = 65_521;
    let mut first = 1_u32;
    let mut second = 0_u32;
    for byte in data {
        first = (first + u32::from(*byte)) % MODULUS;
        second = (second + first) % MODULUS;
    }
    (second << 16) | first
}

fn invalid(message: impl Into<String>) -> PatchError {
    PatchError::InvalidVcdiff(message.into())
}
