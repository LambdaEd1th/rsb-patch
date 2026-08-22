# rsb-patch

`rsb-patch` is an independent pure Rust reader, writer, encoder, and decoder
for PopCap RSBPatch (`PBSR`) files. It follows the package and packet record
layout used by Twinning and does not depend on the Toolkit GUI, a CLI, or an
aggregate SDK.

The bundled VCDIFF implementation supports:

- RFC 3284 sectioned delta windows;
- open-vcdiff's interleaved `S` extension used by PopCap tooling and Twinning;
- source-dictionary and previous-target windows;
- ADD, RUN, and overlapping COPY instructions with the RFC address caches;
- optional Adler32 window verification;
- a configurable decoded-output limit for untrusted files.

New deltas default to the Twinning-compatible interleaved representation.

## Installation

```toml
[dependencies]
rsb-patch = { git = "https://github.com/LambdaEd1th/rsb-patch" }
```

The Cargo package uses a hyphen, while Rust imports it with an underscore:

```rust
use rsb_patch::vcdiff;

let before = b"old resource data";
let after = b"new resource data";
let delta = vcdiff::encode(before, after)?;
assert_eq!(vcdiff::decode(before, &delta)?, after);
# Ok::<(), rsb_patch::PatchError>(())
```

## RSBPatch containers

`RsbPatch` represents the `PBSR` package header, its optional information
section delta, and the ordered packet records. `PacketPatch` provides the
packet name, original MD5, and optional VCDIFF payload. Both types verify the
original data's MD5 before applying a delta.

```rust
use rsb_patch::{RsbPatch, md5_hash};

let before = b"old information";
let patch = RsbPatch {
    all_after_size: 4096,
    before_hash: md5_hash(before),
    information_patch: None,
    packets: Vec::new(),
};

let encoded = patch.to_bytes()?;
let decoded = RsbPatch::read(encoded.as_slice())?;
assert_eq!(decoded.apply_information(before)?, before);
# Ok::<(), rsb_patch::PatchError>(())
```

## License

Licensed under the GNU Affero General Public License v3.0 or later
(`AGPL-3.0-or-later`).
