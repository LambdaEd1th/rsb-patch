# rsb-patch

Read, create and apply PopCap Resource Stream Bundle patches in pure Rust.
The semantic FourCC is `RSBP`. Its little-endian bytes on disk are `PBSR`.
The default `rsb` feature supports RSB v4 archives on native and WebAssembly
targets.

```toml
[dependencies]
rsb-patch = { git = "https://github.com/LambdaEd1th/rsb-patch.git" }
```

## Create and apply

Creation defaults to International with strict validation. Application
defaults to automatic selection.

```rust,no_run
# #[cfg(feature = "rsb")] {
use rsb_patch::{PatchApplyOptions, PatchCreateOptions, PatchProfile, RsbPatch};

let source = std::fs::read("source.rsb")?;
let target = std::fs::read("target.rsb")?;
let patch = RsbPatch::create(&source, &target, PatchCreateOptions::default())?;
let bytes = patch.to_bytes()?;
let parsed = RsbPatch::parse(&bytes)?;
let (profile, output) = parsed.apply_and_report_profile(&source, PatchApplyOptions::automatic())?;
assert_eq!(profile, PatchProfile::International);
assert_eq!(output, target);
# }
# Ok::<(), Box<dyn std::error::Error>>(())
```

| Profile | Header | Packet delta basis and write policy |
| --- | --- | --- |
| `International` | `Packed48` | Stored RSG bytes in physical target order |
| `China` | `Aligned56` | PvZ2 China iOS texture expansion with fixed output slots |
| `TwinningRaw` | `Packed48` | Expanded, aligned partitions with rebuilt offsets, sizes and pool capacities |

Use `patch.detect_profile(&source)` to inspect the choice separately.
After checking the source metadata, a 56-byte header selects China.
For a 48-byte header the first distinguishing source MD5 selects either
International or Twinning Raw. Every record is verified during application.
If all packets are new or both dictionaries are identical, automatic
selection returns `PatchError::AmbiguousProfile`. Set the known profile
explicitly with `PatchApplyOptions::new(PatchProfile::International)`.
An ambiguous header requires a separate explicit layout when parsing.

The `strict` switch on both options types controls only the international
iOS name, final alignment and delta limits. Setting it to `false` permits
full 128-byte names, an unpadded packet end and generic delta limits.
This setting is local and does not change the wire format. Automatic
selection never relaxes it. Source hashes, structural checks and caller
budgets always apply. China and Twinning Raw retain their own rules.

The 56-byte layout preserves both four-byte alignment regions. Both layouts
store a 64-bit declared target size and use 152-byte records followed by
any packet delta.

Fixed layouts append packets by target offset, even when the packet table
uses a different order. Creation rejects overlaps, gaps and unrepresentable
tail data. The iOS limits require final alignment to 2,048 bytes. Each
record names a source dictionary. Exact matches take priority. A unique
ASCII case-only rename can reuse the original spelling. Names use a
reversible single-byte mapping with 128 bytes per field. The iOS limits
reserve one byte for the NUL terminator.

`TwinningRaw` uses the RSG compression profile and can resize packets.
Repacking updates the corresponding table rows and grows shared AutoPool
slots as needed. `China` preserves the information and general sections of
each transformed packet. For flags 1 and 2 with nonempty texture data it
expands just the texture and encodes it with zlib level 6 or Zstandard
level 19, respectively. Source and target flags are independent. Creation
checks the compressed frame against the target slot before emitting a
delta. Recompression can change stored bytes while preserving decoded data.

## Inspect a container

`RsbPatch::parse` borrows delta slices. It checks record boundaries and
the input end for both layouts. Use `parse_with_layout` when detection
reports `AmbiguousHeaderLayout`. Use `read_from` with an explicit layout
and limits to read owned payloads from an `io::Read` stream.

```rust
use rsb_patch::{PatchReadLimits, RsbPatch, md5_hash};

let source = b"source metadata";
let bytes = RsbPatch {
    declared_target_size: 4096,
    source_metadata_md5: md5_hash(source),
    ..Default::default()
}.to_bytes()?;

let limits = PatchReadLimits::new(128, 1 << 20, 8 << 20);
let patch = RsbPatch::parse_with_limits(&bytes, limits)?;
assert_eq!(patch.header_layout.encoded_len(), 48);
assert_eq!(patch.apply_metadata(source)?, source);
# Ok::<(), rsb_patch::PatchError>(())
```

Application verifies the complete source metadata MD5 and each packet's
source MD5 using the selected dictionary representation. A new packet
uses an empty dictionary. `PatchReadLimits` bounds the record count,
each encoded delta and their combined length. Set
`PatchApplyOptions::max_archive_size` separately from
`vcdiff::DecodeOptions::max_output_size`.

The iOS rules also limit the cumulative output of each VCDIFF file
across all windows. Dictionaries up to 64 MiB allow 64 MiB of output.
For larger dictionaries China uses the dictionary length. International
uses `floor((dictionary_bytes + delta_bytes) * 1.001)`.

## Standalone VCDIFF

Set `default-features = false` to use the container and VCDIFF APIs without
the archive codecs. The optional `serde` feature enables serialization of
header layouts and available profiles.

```rust
use rsb_patch::vcdiff;

let source = b"old resource data";
let target = b"new resource data";
let delta = vcdiff::encode(source, target)?;
assert_eq!(vcdiff::decode(source, &delta)?, target);
# Ok::<(), rsb_patch::PatchError>(())
```

The encoder defaults to open-vcdiff's interleaved `S` extension. Select
`vcdiff::EncodeOptions::standard()` for RFC 3284 sectioned windows.
The decoder supports source and prior-target windows, overlapping COPY,
custom code tables, NEAR/SAME address caches and optional Adler32 checks.

## License

GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`).
