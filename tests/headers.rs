use std::borrow::Cow;
use std::io::Cursor;

use PatchHeaderLayout::{Aligned56, Packed48};
use rsb_patch::{
    PacketPatchRecord, PatchError, PatchHeaderLayout, PatchReadLimits, RsbPatch, md5_hash, vcdiff,
};

#[test]
fn both_layouts_preserve_large_sizes_and_borrow_payloads() {
    for layout in [Packed48, Aligned56] {
        let padding = if layout == Aligned56 {
            [1, 2, 3, 4, 5, 6, 7, 8]
        } else {
            [0; 8]
        };
        let patch = RsbPatch {
            header_layout: layout,
            alignment_bytes: padding,
            declared_target_size: 0x1_0000_1234,
            source_metadata_md5: md5_hash(b"original metadata"),
            metadata_delta: Some(
                vcdiff::encode(b"original metadata", b"next metadata")
                    .unwrap()
                    .into(),
            ),
            records: vec![PacketPatchRecord {
                source_lookup_name: "Atlas".into(),
                source_md5: md5_hash(b"abc"),
                delta: Some(vcdiff::encode(b"abc", b"123").unwrap().into()),
            }],
        };
        let bytes = patch.to_bytes().unwrap();
        let offset = if layout == Packed48 { 12 } else { 16 };
        assert_eq!(
            &bytes[offset..offset + 8],
            &patch.declared_target_size.to_le_bytes()
        );
        if layout == Aligned56 {
            assert_eq!(&bytes[12..16], &[1, 2, 3, 4]);
            assert_eq!(&bytes[52..56], &[5, 6, 7, 8]);
        }
        let borrowed = RsbPatch::parse(&bytes).unwrap();
        assert_eq!(borrowed, patch);
        assert!(matches!(borrowed.records[0].delta, Some(Cow::Borrowed(_))));
        let metadata = borrowed.metadata_delta.as_deref().unwrap();
        assert_eq!(metadata.as_ptr(), bytes[layout.encoded_len()..].as_ptr());
        let streamed =
            RsbPatch::read_from(Cursor::new(&bytes), layout, PatchReadLimits::default()).unwrap();
        assert_eq!(streamed, patch);
        assert!(matches!(streamed.records[0].delta, Some(Cow::Owned(_))));
        assert_eq!(streamed.to_bytes().unwrap(), bytes);
        assert_eq!(
            borrowed.apply_metadata(b"original metadata").unwrap(),
            b"next metadata"
        );
        for n in [
            layout.encoded_len() - 1,
            layout.encoded_len(),
            bytes.len() - 1,
        ] {
            assert!(
                RsbPatch::parse_with_layout(&bytes[..n], layout, PatchReadLimits::default())
                    .is_err()
            );
        }
        let limits = PatchReadLimits::new(1, 2, 10);
        assert!(matches!(
            RsbPatch::read_from(&bytes[..], layout, limits),
            Err(PatchError::ContainerLimitExceeded { .. })
        ));
        assert!(matches!(
            RsbPatch::parse_with_limits(&bytes, limits),
            Err(PatchError::ContainerLimitExceeded { .. })
        ));
    }
}

#[test]
fn zero_length_containers_are_distinguished_by_the_input_boundary() {
    for header_layout in [Packed48, Aligned56] {
        let patch = RsbPatch {
            header_layout,
            ..Default::default()
        };
        let bytes = patch.to_bytes().unwrap();
        assert_eq!(bytes.len(), header_layout.encoded_len());
        assert_eq!(RsbPatch::parse(&bytes).unwrap(), patch);
        let mut trailing = bytes;
        trailing.push(1);
        assert!(RsbPatch::parse(&trailing).is_err());
    }
}

#[test]
fn requires_explicit_selection_when_both_layouts_fit() {
    let mut bytes = vec![0; 205];
    bytes[..4].copy_from_slice(b"PBSR");
    bytes[4] = 1;
    bytes[8] = 2;
    // Packed: one record with a five-byte delta. Aligned: no records,
    // metadata spans the other layout's name, digest and payload.
    bytes[24] = 149;
    bytes[40] = 1;
    bytes[48] = 1;
    bytes[52] = 5;
    for start in [56, 200] {
        bytes[start..start + 5].copy_from_slice(&[0xd6, 0xc3, 0xc4, 0, 0]);
    }
    assert!(matches!(
        RsbPatch::parse(&bytes),
        Err(PatchError::AmbiguousHeaderLayout)
    ));
    for layout in [Packed48, Aligned56] {
        let read = RsbPatch::parse_with_layout(&bytes, layout, PatchReadLimits::default()).unwrap();
        assert_eq!(read.header_layout, layout);
        assert_eq!(read.to_bytes().unwrap(), bytes);
    }

    // A structurally valid alternate layout can be excluded if only one
    // interpretation starts every present payload with VCDIFF magic.
    bytes[56] = 0;
    assert_eq!(RsbPatch::parse(&bytes).unwrap().header_layout, Packed48);
    bytes[56] = 0xd6;
    bytes[200] = 0;
    assert_eq!(RsbPatch::parse(&bytes).unwrap().header_layout, Aligned56);
}

#[test]
fn short_inputs_never_reserve_the_declared_delta_size() {
    let mut bytes = RsbPatch::default().to_bytes().unwrap();
    bytes[20..24].copy_from_slice(&i32::MAX.to_le_bytes());
    bytes[44] = 1;
    assert!(RsbPatch::parse(&bytes).is_err());
    assert!(RsbPatch::read_from(&bytes[..], Packed48, PatchReadLimits::default()).is_err());
    let bad = RsbPatch {
        alignment_bytes: [1; 8],
        ..Default::default()
    };
    assert!(matches!(
        bad.to_bytes(),
        Err(PatchError::UnexpectedAlignmentBytes)
    ));
}
