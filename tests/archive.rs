#![cfg(feature = "rsb")]

use std::io::{Cursor, Seek, SeekFrom, Write};

use rsb_archive::{
    AutoPoolInfo, RSB_MAGIC, ResourceIndexEntry, Rsb, RsbArchiveEdit, RsbHeader, RsbPtxInfo,
    RsbWriter, RsgPacketAddition, RsgPacketEdit, RsgPacketGroup, RsgRecord, UnpackedFile, pack_rsg,
    rebuild_rsb, unpack_rsg,
};
use rsb_patch::{PatchApplyOptions, PatchCreateOptions, PatchProfile, RsbPatch};

#[path = "archive/clients.rs"]
mod clients;
#[path = "archive/detection.rs"]
mod detection;
#[path = "archive/layout.rs"]
mod layout;

const PACKET_OFFSET: u32 = 0x1000;

#[test]
fn international_reconstructs_a_changed_archive_byte_exactly() {
    let before = sample_archive();
    let after = edit_sample(&before, b"changed packet contents");
    let patch = RsbPatch::create(
        &before,
        &after,
        PatchCreateOptions::new(PatchProfile::International),
    )
    .unwrap();
    let serialized = patch.to_bytes().unwrap();
    let patch = RsbPatch::parse(serialized.as_slice()).unwrap();
    let reconstructed = patch
        .apply_to_archive(&before, PatchApplyOptions::new(PatchProfile::International))
        .unwrap();
    assert_eq!(reconstructed, after);
}

#[test]
fn international_supports_removed_and_new_packets() {
    let before = sample_archive();
    let after = rebuild_rsb(
        &before,
        &RsbArchiveEdit {
            removed_packets: vec![0],
            added_packets: vec![RsgPacketAddition {
                name: "Replacement_Common".into(),
                version: 4,
                compression_flags: 3,
                files: vec![sample_file("DATA/REPLACEMENT.RTON", b"replacement")],
                group: Some(RsgPacketGroup {
                    name: "Replacement_Common".into(),
                    is_composite: false,
                    resolution_filter: 0,
                    secondary_filter_raw: [0; 4],
                    extra_word: 0,
                }),
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let patch = RsbPatch::create(
        &before,
        &after,
        PatchCreateOptions::new(PatchProfile::International),
    )
    .unwrap();
    assert_eq!(patch.records.len(), 1);
    assert_eq!(patch.records[0].source_lookup_name, "Replacement_Common");
    assert!(matches!(
        patch.apply_to_archive(&before, PatchApplyOptions::default()),
        Err(rsb_patch::PatchError::AmbiguousProfile)
    ));
    assert_eq!(
        patch
            .apply_to_archive(&before, PatchApplyOptions::new(PatchProfile::International))
            .unwrap(),
        after
    );
}

#[test]
fn raw_mode_recompresses_and_rewrites_packet_metadata() {
    let before = sample_archive();
    let after = edit_sample(&before, b"raw packet contents with a different length");
    let patch = RsbPatch::create(
        &before,
        &after,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    let reconstructed = patch
        .apply_to_archive(&before, PatchApplyOptions::new(PatchProfile::TwinningRaw))
        .unwrap();

    let mut archive = Rsb::open(Cursor::new(&reconstructed)).unwrap();
    let infos = archive.read_rsg_info().unwrap();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].rsg_offset, archive.header.information_section_size);
    assert_eq!(infos[0].rsg_offset % 0x1000, 0);
    assert_eq!(infos[0].rsg_length % 0x1000, 0);
    let offset = archive.header.packet_table_offset as usize;
    let start = infos[0].rsg_offset as usize;
    assert_eq!(
        &reconstructed[offset + 160..offset + 164],
        &reconstructed[start + 32..start + 36]
    );
    let pool = archive.header.pool_table_offset as usize;
    let field = |at: usize| u32::from_le_bytes(reconstructed[at..at + 4].try_into().unwrap());
    assert_eq!(field(pool + 128), field(start + 24) + field(start + 32));
    let files = unpack_rsg(&mut Cursor::new(archive.extract_packet(&infos[0]).unwrap())).unwrap();
    assert_eq!(
        files[0].data,
        b"raw packet contents with a different length"
    );
}

#[test]
fn raw_mode_preserves_inner_zlib_files_and_unknown_record_fields() {
    let mut source = sample_archive();
    source[0x500 + 136..0x500 + 140].copy_from_slice(&[9, 8, 7, 6]);
    source[0x300 + 188] = 91;
    let compressed = rsb_archive::compress_zlib(b"zlib file inside RSG").unwrap();
    for flags in 0..=3 {
        let target = edit_with_flags(&source, &compressed, flags);
        let patch = RsbPatch::create(
            &source,
            &target,
            PatchCreateOptions::new(PatchProfile::TwinningRaw),
        )
        .unwrap();
        let rebuilt = patch
            .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
            .unwrap();
        let mut archive = Rsb::open(Cursor::new(&rebuilt)).unwrap();
        let pool = archive.header.pool_table_offset as usize;
        let packet = archive.header.packet_table_offset as usize;
        assert_eq!(&rebuilt[pool + 136..pool + 140], &[9, 8, 7, 6]);
        assert_eq!(rebuilt[packet + 188], 91);
        let info = &archive.read_rsg_info().unwrap()[0];
        let files = rsb_archive::unpack_rsg_bytes(&archive.extract_packet(info).unwrap()).unwrap();
        assert_eq!(files[0].data, compressed);
    }
}

fn edit_sample(source: &[u8], contents: &[u8]) -> Vec<u8> {
    edit_with_flags(source, contents, 3)
}

fn edit_with_flags(source: &[u8], contents: &[u8], flags: u32) -> Vec<u8> {
    rebuild_rsb(
        source,
        &RsbArchiveEdit {
            packets: vec![RsgPacketEdit {
                packet_index: 0,
                original_paths: vec!["DATA/OLD.RTON".into()],
                name: "Sample_Common".into(),
                version: 4,
                compression_flags: flags,
                files: vec![sample_file("DATA/OLD.RTON", contents)],
            }],
            ..Default::default()
        },
    )
    .unwrap()
}

fn sample_file(path: &str, data: &[u8]) -> UnpackedFile {
    UnpackedFile {
        path: path.into(),
        data: data.into(),
        texture: None,
    }
}

fn sample_archive() -> Vec<u8> {
    let mut packet = Cursor::new(Vec::new());
    pack_rsg(
        &mut packet,
        &[sample_file("DATA/OLD.RTON", b"old packet contents")],
        4,
        3,
    )
    .unwrap();
    let mut packet = packet.into_inner();
    let packet_head = rsb_archive::RsgHeader::from_packet(&packet)
        .unwrap()
        .descriptor();
    packet.resize(packet.len().next_multiple_of(0x1000), 0);

    let mut header = RsbHeader {
        magic: RSB_MAGIC,
        version: 4,
        information_section_size: PACKET_OFFSET,
        resource_path_section_size: 0,
        resource_path_section_offset: 0x100,
        packet_name_index_size: 0,
        packet_name_index_offset: 0x200,
        packet_count: 1,
        packet_table_offset: 0x300,
        packet_record_stride: 204,
        composite_count: 0,
        composite_table_offset: 0,
        composite_record_stride: 1156,
        composite_name_index_size: 0,
        composite_name_index_offset: 0,
        pool_count: 1,
        pool_table_offset: 0x500,
        pool_record_stride: 152,
        texture_count: 0,
        texture_table_offset: 0x600,
        texture_record_stride: 16,
        manifest_groups_offset: 0,
        manifest_resources_offset: 0,
        manifest_strings_offset: 0,
        information_without_manifest_section_size: PACKET_OFFSET,
    };
    let info = RsgRecord {
        name: "Sample_Common".into(),
        rsg_offset: PACKET_OFFSET,
        rsg_length: packet.len() as u32,
        pool_index: rsb_archive::PoolIndex(0),
        texture_count: 0,
        first_texture_index: 0,
        packet_descriptor: Some(packet_head),
    };

    let mut output = Cursor::new(vec![0; PACKET_OFFSET as usize]);
    output.seek(SeekFrom::Start(0x100)).unwrap();
    let (offset, size) = RsbWriter::new(&mut output)
        .write_resource_index(&[ResourceIndexEntry {
            path: "DATA/OLD.RTON".into(),
            packet_index: rsb_archive::PacketIndex(0),
        }])
        .unwrap();
    header.resource_path_section_offset = offset;
    header.resource_path_section_size = size;
    output.seek(SeekFrom::Start(0x200)).unwrap();
    let (offset, size) = RsbWriter::new(&mut output)
        .write_name_index(&[(info.name.clone(), rsb_archive::PacketIndex(0))])
        .unwrap();
    header.packet_name_index_offset = offset;
    header.packet_name_index_size = size;
    output.seek(SeekFrom::Start(0x300)).unwrap();
    RsbWriter::new(&mut output)
        .write_rsg_info(std::slice::from_ref(&info))
        .unwrap();
    output.seek(SeekFrom::Start(0x500)).unwrap();
    RsbWriter::new(&mut output)
        .write_autopool_info(&[AutoPoolInfo {
            name: "Sample_Common_AutoPool".into(),
            general_slot_bytes: 0x1000,
            texture_slot_bytes: 0,
            slot_count: 1,
            extra_words: [0; 3],
        }])
        .unwrap();
    output.seek(SeekFrom::Start(0)).unwrap();
    RsbWriter::new(&mut output).write_header(&header).unwrap();
    output
        .seek(SeekFrom::Start(u64::from(PACKET_OFFSET)))
        .unwrap();
    output.write_all(&packet).unwrap();
    output.into_inner()
}

fn china_archive(contents: &[u8], byte: u8, width: u32) -> Vec<u8> {
    let height = 16;
    china_archive_with_texture(
        contents,
        vec![byte; (width * height * 4) as usize],
        RsbPtxInfo {
            global_texture_index: 0,
            width: width as i32,
            height: height as i32,
            pitch: (width * 4) as i32,
            format: 0,
            extra_word_10: None,
            extra_word_14: None,
        },
    )
}

fn china_archive_with_texture(contents: &[u8], data: Vec<u8>, info: RsbPtxInfo) -> Vec<u8> {
    china_archive_with_codec(contents, data, info, 2)
}

fn china_archive_with_codec(
    contents: &[u8],
    data: Vec<u8>,
    info: RsbPtxInfo,
    flags: u32,
) -> Vec<u8> {
    use rsb_archive::{RsgProfile, TextureEntryInfo, rebuild_rsb_with_profile};
    rebuild_rsb_with_profile(
        &sample_archive(),
        &RsbArchiveEdit {
            packets: vec![RsgPacketEdit {
                packet_index: 0,
                original_paths: vec!["DATA/OLD.RTON".into()],
                name: "Sample_Common".into(),
                version: 4,
                compression_flags: 2,
                files: vec![sample_file("DATA/OLD.RTON", contents)],
            }],
            added_packets: vec![RsgPacketAddition {
                name: "Atlas".into(),
                version: 4,
                compression_flags: flags,
                files: vec![UnpackedFile {
                    path: "ATLAS.PTX".into(),
                    data,
                    texture: Some(TextureEntryInfo {
                        local_texture_index: 0,
                        width: info.width as u32,
                        height: info.height as u32,
                    }),
                }],
                group: Some(RsgPacketGroup {
                    name: "Atlas".into(),
                    is_composite: false,
                    resolution_filter: 0,
                    secondary_filter_raw: [0; 4],
                    extra_word: 0,
                }),
            }],
            ptx_infos: Some(vec![info]),
            ..Default::default()
        },
        RsgProfile::China,
    )
    .unwrap()
}

#[test]
fn patches_preserve_local_etc1_edits_and_their_alpha_planes() {
    use rsb_archive::{
        PtxDescriptor, PtxEncoder, PtxFormat, PtxPayload, PtxRsbMetadata, Rgba8Surface,
    };

    let archive = |bytes| {
        china_archive_with_texture(
            b"unchanged",
            bytes,
            RsbPtxInfo {
                global_texture_index: 0,
                width: 8,
                height: 4,
                pitch: 4,
                format: 147,
                extra_word_10: None,
                extra_word_14: None,
            },
        )
    };
    let pixels = [210, 80, 5, 102].repeat(16);
    let sprite = Rgba8Surface::new(&pixels, 4, 4, 16).unwrap();
    for (format, alpha_bytes) in [
        (PtxFormat::Etc1A8, 32),
        (PtxFormat::Etc1CompressedAlpha, 16),
        (PtxFormat::Etc1Palette, 5),
    ] {
        // A zero palette header uses the implicit transparent/opaque pair.
        let original = vec![0; 16 + alpha_bytes];
        let descriptor =
            PtxDescriptor::from_rsb_payload(8, 4, PtxRsbMetadata::new(147), &original).unwrap();
        assert_eq!(descriptor.format, format);
        let payload = PtxPayload::parse(&original, descriptor).unwrap();
        let edited = PtxEncoder::replace_etc1_region(&payload, 4, 0, sprite).unwrap();
        assert_eq!(&edited[..8], &original[..8]);
        assert_ne!(&edited[8..16], &original[8..16]);
        assert_ne!(&edited[16..], &original[16..]);
        let before = archive(original);
        let after = archive(edited);
        assert_texture_patch(&before, &after, format);
    }
}

#[test]
fn patches_preserve_astc_edge_edits_without_recompressing_neighbor_blocks() {
    use rsb_archive::{
        AstcQuality, PtxDescriptor, PtxEncoder, PtxFormat, PtxPayload, Rgba8Surface,
        decode_astc_rgba8,
    };

    let archive = |data| {
        china_archive_with_texture(
            b"unchanged",
            data,
            RsbPtxInfo {
                global_texture_index: 0,
                width: 13,
                height: 9,
                pitch: 48,
                format: 161,
                extra_word_10: None,
                extra_word_14: None,
            },
        )
    };
    let format = PtxFormat::from(161);
    let descriptor = PtxDescriptor::new(13, 9, format).unwrap();
    // Preserve five original blocks, including non-constant endpoint modes.
    let original = [
        242, 8, 151, 181, 76, 23, 243, 139, 194, 177, 229, 160, 88, 114, 126, 252,
    ]
    .repeat(6);
    let payload = PtxPayload::parse(&original, descriptor).unwrap();
    let pixels = [5, 9, 17, 175].repeat(12);
    let sprite = Rgba8Surface::new(&pixels, 3, 4, 12).unwrap();
    let edited =
        PtxEncoder::replace_astc_region(&payload, 10, 5, sprite, AstcQuality::MEDIUM).unwrap();
    assert_eq!(&original[..80], &edited[..80]);
    let image = decode_astc_rgba8(&edited, 13, 9, 5, 5).unwrap();
    assert_eq!(image.get_pixel(12, 8).0, [5, 9, 17, 175]);
    assert_texture_patch(&archive(original), &archive(edited), format);
}

#[test]
fn patches_preserve_row_padding_and_partial_tiles_without_a_gpu() {
    use rsb_archive::{
        ChannelOrder, PtxDecoder, PtxDescriptor, PtxEncoder, PtxFormat, PtxPayload,
        PtxPayloadLayout, Rgba8Surface,
    };

    let (width, height) = (35, 33);
    let pixel = Rgba8Surface::new(&[0; 4], 1, 1, 4).unwrap();
    for code in (0..=3).chain(21..=23).chain(200..=210) {
        let format = PtxFormat::from(code);
        let pitch = format.bytes_per_pixel().map(|n| width * n + 3);
        let descriptor = PtxDescriptor::new(width, height, format)
            .unwrap()
            .with_row_pitch(pitch)
            .with_channel_order(ChannelOrder::Bgra);
        let len = PtxPayloadLayout::for_encode(descriptor).unwrap().total_len;
        // Leave a recognizable sentinel in the row and tile padding.
        let original = vec![0xa5; len];
        let payload = PtxPayload::parse(&original, descriptor).unwrap();
        let edited =
            PtxEncoder::replace_packed_region(&payload, width - 1, height - 1, pixel).unwrap();
        let bpp = format.bytes_per_pixel().unwrap_or(2) as usize;
        let offset = if format.is_tiled() {
            // The bottom-right texel falls in the fourth 32x32 tile.
            (3 * 32 * 32 + 2) * bpp
        } else {
            ((height - 1) * pitch.unwrap()) as usize + (width - 1) as usize * bpp
        };
        let mut expected = original.clone();
        expected[offset..offset + bpp].fill(0);
        assert_eq!(edited, expected, "{format:?}");
        let decode = |data: &[u8]| {
            PtxDecoder::decode_payload(&PtxPayload::parse(data, descriptor).unwrap()).unwrap()
        };
        assert_ne!(
            decode(&original).get_pixel(width - 1, height - 1),
            decode(&edited).get_pixel(width - 1, height - 1)
        );
        let archive = |data| {
            china_archive_with_texture(
                b"unchanged",
                data,
                RsbPtxInfo {
                    global_texture_index: 0,
                    width: width as i32,
                    height: height as i32,
                    pitch: pitch.unwrap_or(0) as i32,
                    format: code,
                    extra_word_10: None,
                    extra_word_14: None,
                },
            )
        };
        assert_texture_patch(&archive(original), &archive(edited), format);
    }
}

fn assert_texture_patch(before: &[u8], after: &[u8], format: rsb_archive::PtxFormat) {
    for (encode, decode) in [
        (
            PatchCreateOptions::new(PatchProfile::TwinningRaw),
            PatchApplyOptions::new(PatchProfile::TwinningRaw),
        ),
        (
            PatchCreateOptions::new(PatchProfile::International),
            PatchApplyOptions::new(PatchProfile::International),
        ),
    ] {
        let patch = RsbPatch::create(before, after, encode).unwrap();
        assert!(patch.records[0].delta.is_none());
        assert!(patch.records[1].delta.is_some());
        let result = patch.apply_to_archive(before, decode).unwrap();
        assert_eq!(result, after, "{format:?}");
    }
}

#[test]
fn round_trips_raw_general_and_zstandard_textures_in_both_modes() {
    let before = china_archive(b"original", 0x10, 16);
    let inner = rsb_archive::compress_zlib(b"precompressed file").unwrap();
    for (byte, width) in [(0x10, 16), (0x11, 16), (0x12, 256)] {
        let after = china_archive(&inner, byte, width);
        for (create, apply) in [
            (
                PatchCreateOptions::new(PatchProfile::TwinningRaw),
                PatchApplyOptions::new(PatchProfile::TwinningRaw),
            ),
            (
                PatchCreateOptions::new(PatchProfile::International),
                PatchApplyOptions::new(PatchProfile::International),
            ),
        ] {
            let patch = RsbPatch::create(&before, &after, create).unwrap();
            assert_eq!(patch.records[1].delta.is_none(), byte == 0x10);
            let bytes = patch.to_bytes().unwrap();
            let parsed = RsbPatch::parse(bytes.as_slice()).unwrap();
            let result = parsed.apply_to_archive(&before, apply).unwrap();
            assert_eq!(result, after);
        }
    }
}

#[test]
fn raw_patches_verify_unchanged_packets_and_keep_their_original_storage() {
    let mut source = sample_archive();
    // A legacy zlib packet can carry application-specific bytes after the stream.
    *source.last_mut().unwrap() = 0x77;
    let mut patch = RsbPatch::create(
        &source,
        &source,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    assert!(patch.records[0].delta.is_none());
    let actual = patch
        .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
        .unwrap();
    assert_eq!(actual, source);
    patch.records[0].source_md5[0] ^= 1;
    assert!(
        patch
            .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
            .is_err()
    );
}

#[test]
fn crossing_profiles_requires_unambiguous_raw_target_metadata() {
    let before = sample_archive();
    let after = china_archive(b"ordinary file", 0x10, 256);
    let patch = RsbPatch::create(
        &before,
        &after,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    assert_eq!(
        patch
            .apply_to_archive(&before, PatchApplyOptions::new(PatchProfile::TwinningRaw))
            .unwrap(),
        after
    );

    // A single padded 4 KiB frame has no identifying length change in the
    // target table. The raw RSBP wire format carries no profile flag.
    let equal = china_archive(b"ordinary file", 0x10, 16);
    let error = RsbPatch::create(
        &before,
        &equal,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap_err();
    assert!(error.to_string().contains("International"));
    let stored = RsbPatch::create(
        &before,
        &equal,
        PatchCreateOptions::new(PatchProfile::International),
    )
    .unwrap();
    assert_eq!(
        stored
            .apply_to_archive(&before, PatchApplyOptions::new(PatchProfile::International))
            .unwrap(),
        equal
    );
}

#[test]
fn raw_target_inherits_china_when_the_last_probe_is_removed() {
    let source = china_archive(b"before", 7, 16);
    let target = rebuild_rsb(
        &source,
        &RsbArchiveEdit {
            removed_packets: vec![1],
            packets: vec![RsgPacketEdit {
                packet_index: 0,
                original_paths: vec!["DATA/OLD.RTON".into()],
                name: "Sample_Common".into(),
                version: 4,
                compression_flags: 2,
                files: vec![sample_file("DATA/OLD.RTON", b"after")],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    let mut archive = Rsb::open(Cursor::new(&target)).unwrap();
    let infos = archive.read_rsg_info().unwrap();
    assert_eq!(
        rsb_archive::RsgProfile::detect_known(
            &mut Cursor::new(&target),
            4,
            &infos,
            target.len() as u64
        )
        .unwrap(),
        None
    );
    let patch = RsbPatch::create(
        &source,
        &target,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    assert_eq!(
        patch
            .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
            .unwrap(),
        target
    );
}

#[test]
fn international_preserves_foreign_zlib_bytes_while_raw_preserves_contents() {
    use rsb_archive::{RsgHeader, RsgPart, compress_rsg_zlib_with_level};
    let source = sample_archive();
    let bytes = b"an ordinary file written using a different encoder".repeat(32);
    let canonical = edit_with_flags(&source, &bytes, 3);
    let mut target = canonical.clone();
    let mut bundle = Rsb::open(Cursor::new(&target)).unwrap();
    let info = bundle.read_rsg_info().unwrap().remove(0);
    let packet = &mut target[info.rsg_offset as usize..][..info.rsg_length as usize];
    let section = RsgHeader::from_packet(packet)
        .unwrap()
        .section(RsgPart::General);
    let different = compress_rsg_zlib_with_level(&section.from_packet(packet).unwrap(), 1).unwrap();
    let range = section.stored_range(packet.len()).unwrap();
    packet[range].copy_from_slice(&different);
    assert_ne!(canonical, target);

    let stored = RsbPatch::create(
        &source,
        &target,
        PatchCreateOptions::new(PatchProfile::International),
    )
    .unwrap();
    assert_eq!(
        stored
            .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::International))
            .unwrap(),
        target
    );
    let raw = RsbPatch::create(
        &source,
        &target,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    let actual = raw
        .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
        .unwrap();
    let mut bundle = Rsb::open(Cursor::new(&actual)).unwrap();
    let info = bundle.read_rsg_info().unwrap().remove(0);
    let files = unpack_rsg(&mut Cursor::new(bundle.extract_packet(&info).unwrap())).unwrap();
    assert_eq!(files[0].path, "DATA/OLD.RTON");
    assert_eq!(files[0].data, bytes);
    assert_eq!(actual, canonical);
}

#[test]
fn raw_rebuilds_a_texture_only_packet_with_the_aligned_empty_general_stream() {
    let before = sample_archive();
    let after = rebuild_rsb(
        &before,
        &RsbArchiveEdit {
            added_packets: vec![RsgPacketAddition {
                name: "Texture".into(),
                version: 4,
                compression_flags: 3,
                files: vec![UnpackedFile {
                    path: "A.PTX".into(),
                    data: vec![11; 64],
                    texture: Some(rsb_archive::TextureEntryInfo {
                        local_texture_index: 0,
                        width: 4,
                        height: 4,
                    }),
                }],
                group: None,
            }],
            ptx_infos: Some(vec![rsb_archive::RsbPtxInfo {
                width: 4,
                height: 4,
                format: 0,
                pitch: 16,
                ..Default::default()
            }]),
            ..Default::default()
        },
    )
    .unwrap();
    let patch = RsbPatch::create(
        &before,
        &after,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    let applied = patch
        .apply_to_archive(&before, PatchApplyOptions::new(PatchProfile::TwinningRaw))
        .unwrap();
    assert_eq!(applied, after);
    let mut bundle = Rsb::open(Cursor::new(&applied)).unwrap();
    let infos = bundle.read_rsg_info().unwrap();
    let p = bundle.extract_packet(&infos[1]).unwrap();
    let h = rsb_archive::RsgHeader::from_packet(&p).unwrap();
    assert_eq!((h.general_decoded_size, h.general_stored_size), (0, 4096));
    assert_eq!(h.texture_offset, h.general_offset + 4096);
}

#[test]
fn raw_apply_retains_reserved_pool_capacity_and_slot_metadata() {
    let source = sample_archive();
    let mut target = edit_sample(&source, b"updated");
    let mut cursor = Cursor::new(&mut target);
    let mut reader = Rsb::open(&mut cursor).unwrap();
    let start = reader.header.pool_table_offset;
    let mut pool = reader.read_autopool_info().unwrap().remove(0);
    pool.general_slot_bytes = 0x30000;
    pool.texture_slot_bytes = 0x20000;
    pool.slot_count = 3;
    pool.extra_words = [0x42, 0x43, 0x44];
    cursor.set_position(start.into());
    RsbWriter::new(cursor)
        .write_autopool_info(std::slice::from_ref(&pool))
        .unwrap();
    let patch = RsbPatch::create(
        &source,
        &target,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    let rebuilt = patch
        .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
        .unwrap();
    let mut archive = Rsb::open(Cursor::new(&rebuilt)).unwrap();
    let pools = archive.read_autopool_info().unwrap();
    assert_eq!(pools[0], pool);
}

#[test]
fn international_and_raw_patches_round_trip_single_byte_rsg_names() {
    let before = sample_archive();
    let after = rebuild_rsb(
        &before,
        &RsbArchiveEdit {
            packets: vec![RsgPacketEdit {
                packet_index: 0,
                original_paths: vec!["DATA/OLD.RTON".into()],
                name: "CaféField".into(),
                version: 4,
                compression_flags: 3,
                files: vec![sample_file("DATA/OLD.RTON", b"updated")],
            }],
            ..Default::default()
        },
    )
    .unwrap();
    for (encode, decode) in [
        (
            PatchCreateOptions::new(PatchProfile::TwinningRaw),
            PatchApplyOptions::new(PatchProfile::TwinningRaw),
        ),
        (
            PatchCreateOptions::new(PatchProfile::International),
            PatchApplyOptions::new(PatchProfile::International),
        ),
    ] {
        let bytes = RsbPatch::create(&before, &after, encode)
            .unwrap()
            .to_bytes()
            .unwrap();
        let patch = RsbPatch::parse(&bytes[..]).unwrap();
        assert_eq!(patch.records[0].source_lookup_name, "CaféField");
        assert_eq!(patch.apply_to_archive(&before, decode).unwrap(), after);
    }
}

#[test]
fn both_patch_modes_preserve_pvrtc_2bpp_and_bgra_with_separate_alpha() {
    use rsb_archive::{PtxEncodeOptions, PtxEncoder, PtxFormat, Rgba8Surface};
    for code in [31, 149] {
        let format = PtxFormat::from(code);
        let archive = |pixel: [u8; 4]| {
            let pixels = pixel.repeat(16 * 8);
            let data = PtxEncoder::encode_surface(
                Rgba8Surface::new(&pixels, 16, 8, 64).unwrap(),
                PtxEncodeOptions::new(format),
            )
            .unwrap();
            china_archive_with_texture(
                b"unchanged",
                data,
                RsbPtxInfo {
                    width: 16,
                    height: 8,
                    format: code,
                    pitch: format.rsb_pitch(16, 0).unwrap(),
                    ..Default::default()
                },
            )
        };
        assert_texture_patch(
            &archive([1, 23, 45, 67]),
            &archive([215, 31, 63, 127]),
            format,
        );
    }
}

#[test]
fn raw_rebuild_uses_the_shared_pool_instead_of_the_packet_row() {
    let source = china_archive(b"before", 10, 32);
    let mut target = china_archive(b"after", 20, 32);
    let mut reader = Rsb::open(Cursor::new(&target)).unwrap();
    let pools = reader.read_autopool_info().unwrap();
    let mut shared = pools[0].clone();
    shared.texture_slot_bytes = pools[1].texture_slot_bytes;
    shared.slot_count = 2;
    let mut header = reader.header;
    header.pool_count = 1;
    let second = (header.packet_table_offset + header.packet_record_stride) as usize;
    target[second + 136..second + 140].fill(0);
    let mut cursor = Cursor::new(&mut target);
    RsbWriter::new(&mut cursor).write_header(&header).unwrap();
    cursor.set_position(header.pool_table_offset.into());
    RsbWriter::new(cursor)
        .write_autopool_info(&[shared])
        .unwrap();
    let patch = RsbPatch::create(
        &source,
        &target,
        PatchCreateOptions::new(PatchProfile::TwinningRaw),
    )
    .unwrap();
    assert!(patch.records.iter().all(|p| p.delta.is_some()));
    let rebuilt = patch
        .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
        .unwrap();
    assert_eq!(rebuilt, target);
}
