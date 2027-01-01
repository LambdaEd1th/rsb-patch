use super::*;
use rsb_archive::{RsgHeader, RsgPart, RsgProfile, unpack_rsg_bytes_with_profile};
use rsb_patch::{PacketDeltaBasis, PatchError, PatchHeaderLayout, md5_hash, vcdiff};

const CHINA: PatchProfile = PatchProfile::China;
const INTL: PatchProfile = PatchProfile::International;

fn china(flags: u32, data: Vec<u8>) -> Vec<u8> {
    let width = data.len() as i32 / 64;
    let info = RsbPtxInfo {
        global_texture_index: 0,
        width,
        height: 16,
        pitch: 4 * width,
        format: 0,
        extra_word_10: None,
        extra_word_14: None,
    };
    china_archive_with_codec(b"unchanged general bytes", data, info, flags)
}

fn packet(bytes: &[u8], index: usize) -> &[u8] {
    let mut r = Rsb::open(Cursor::new(bytes)).unwrap();
    let row = &r.read_rsg_info().unwrap()[index];
    let start = row.rsg_offset as usize;
    &bytes[start..start + row.rsg_length as usize]
}

fn expand(bytes: &[u8]) -> Vec<u8> {
    let h = RsgHeader::read_from(&mut &bytes[..])
        .unwrap()
        .with_profile(RsgProfile::China)
        .unwrap();
    let mut out = bytes[..h.texture_offset as usize].to_vec();
    out.extend_from_slice(&h.section(RsgPart::Texture).from_packet(bytes).unwrap());
    out
}

#[test]
fn both_clients_support_standard_and_interleaved_vcdiff() {
    let source = sample_archive();
    let target = edit_sample(&source, b"next");
    for (profile, layout) in [
        (INTL, PatchHeaderLayout::Packed48),
        (CHINA, PatchHeaderLayout::Aligned56),
    ] {
        for (encoder, version) in [
            (vcdiff::EncodeOptions::standard(), 0),
            (vcdiff::EncodeOptions::interleaved(), 0x53),
        ] {
            let patch = RsbPatch::create(
                &source,
                &target,
                PatchCreateOptions {
                    vcdiff: encoder,
                    ..PatchCreateOptions::new(profile)
                },
            )
            .unwrap();
            let wire = patch.to_bytes().unwrap();
            let decoded = RsbPatch::parse(&wire).unwrap();
            assert_eq!(decoded.header_layout, layout);
            assert_eq!(decoded.records[0].delta.as_deref().unwrap()[3], version);
            assert!(
                decoded
                    .apply_to_archive(&source, PatchApplyOptions::new(profile))
                    .unwrap()
                    == target
            );
            let other = if profile == CHINA { INTL } else { CHINA };
            assert!(matches!(
                decoded.apply_to_archive(&source, PatchApplyOptions::new(other)),
                Err(PatchError::ProfileLayoutMismatch { .. })
            ));
        }
    }
}

#[test]
fn china_chooses_the_source_and_target_texture_codecs_independently() {
    assert_eq!(CHINA.packet_delta_basis(), PacketDeltaBasis::ChinaTexture);
    for (from, to) in [(2, 2), (2, 1), (1, 2), (1, 1), (0, 1), (2, 0)] {
        let source = china(from, vec![17; 8192]);
        let target = china(to, vec![238; 8192]);
        let p = RsbPatch::create(&source, &target, PatchCreateOptions::new(CHINA)).unwrap();
        let rec = &p.records[1];
        let dictionary = expand(packet(&source, 1));
        assert_eq!(rec.source_md5, md5_hash(&dictionary));
        assert!(rec.apply(&dictionary).unwrap() == expand(packet(&target, 1)));
        let rebuilt = p
            .apply_to_archive(&source, PatchApplyOptions::new(CHINA))
            .unwrap();
        let h = Rsb::open(Cursor::new(&target)).unwrap().header;
        let meta = h.information_section_size as usize;
        assert!(rebuilt[..meta] == target[..meta]);
        assert_eq!(rebuilt.len(), target.len());
        assert!(packet(&source, 0) == packet(&rebuilt, 0));
        let data = unpack_rsg_bytes_with_profile(packet(&rebuilt, 1), RsgProfile::China).unwrap();
        assert!(data[0].data == vec![238; 8192]);
        if to != 1 {
            assert!(rebuilt == target);
        }
    }
}

#[test]
fn china_copies_preserve_the_frame_and_verify_both_record_and_metadata_digests() {
    let source = china(1, vec![7; 4096]);
    let mut p = RsbPatch::create(&source, &source, PatchCreateOptions::new(CHINA)).unwrap();
    let apply = PatchApplyOptions::new(CHINA);
    assert!(p.records.iter().all(|r| r.delta.is_none()));
    assert_eq!(p.records[1].source_md5, md5_hash(packet(&source, 1)));
    assert!(p.apply_to_archive(&source, apply).unwrap() == source);
    p.source_metadata_md5[0] ^= 1;
    assert!(matches!(
        p.apply_to_archive(&source, apply),
        Err(PatchError::HashMismatch { .. })
    ));
    p.source_metadata_md5[0] ^= 1;
    p.records[1].source_md5 = md5_hash(&expand(packet(&source, 1)));
    assert!(p.apply_to_archive(&source, apply).unwrap() == source);
    p.records[1].source_md5[0] ^= 1;
    assert!(matches!(
        p.apply_to_archive(&source, apply),
        Err(PatchError::HashMismatch { .. })
    ));
}

#[test]
fn new_china_texture_uses_an_empty_dictionary() {
    let source = sample_archive();
    let target = china(2, vec![42; 4096]);
    let p = RsbPatch::create(&source, &target, PatchCreateOptions::new(CHINA)).unwrap();
    assert_eq!(p.records[1].source_md5, md5_hash(&[]));
    assert!(
        p.apply_to_archive(&source, PatchApplyOptions::new(CHINA))
            .unwrap()
            == target
    );
}

fn boundary_texture(mut seed: u32, length: usize) -> Vec<u8> {
    let mut data = vec![0; 8192];
    for b in &mut data[..length] {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        *b = seed as u8;
    }
    data
}

#[test]
fn creation_and_application_reject_a_zlib_frame_one_byte_too_large() {
    let source = china(1, vec![1; 8192]);
    let target = china(1, boundary_texture(1, 4019));
    let options = PatchCreateOptions::new(CHINA);
    let failure = |e| {
        assert!(matches!(
            e,
            PatchError::TextureSlotTooSmall {
                required: 4097,
                capacity: 4096,
                ..
            }
        ))
    };
    failure(RsbPatch::create(&source, &target, options).unwrap_err());
    // Simulate an external producer whose encoder used different zlib settings.
    let mut p = RsbPatch::create(&source, &source, options).unwrap();
    let original = expand(packet(&source, 1));
    let updated = expand(packet(&target, 1));
    p.records[1].source_md5 = md5_hash(&original);
    p.records[1].delta = Some(vcdiff::encode(&original, &updated).unwrap().into());
    failure(
        p.apply_to_archive(&source, PatchApplyOptions::new(CHINA))
            .unwrap_err(),
    );
}

#[test]
fn smaller_zlib_frames_keep_the_declared_capacity_and_zero_fill_the_slot() {
    let source = china(2, vec![2; 8192]);
    let target = china(1, boundary_texture(4, 4017));
    let p = RsbPatch::create(&source, &target, PatchCreateOptions::new(CHINA)).unwrap();
    let out = p
        .apply_to_archive(&source, PatchApplyOptions::new(CHINA))
        .unwrap();
    let bytes = packet(&out, 1);
    let h = RsgHeader::read_from(&mut &bytes[..]).unwrap();
    assert_eq!(h.texture_stored_size, 8192);
    let data = &bytes[h.texture_offset as usize..];
    // Reference zlib default, one-shot deflate, 4,096 bytes.
    assert_eq!(
        md5_hash(&data[..4096]),
        [
            91, 172, 37, 127, 88, 73, 46, 69, 244, 163, 1, 112, 136, 232, 94, 221
        ]
    );
    assert!(data[4096..].iter().all(|&x| x == 0));
    assert!(expand(bytes) == expand(packet(&target, 1)));
}

#[test]
fn client_limits_use_the_actual_dictionary_and_encoded_delta_lengths() {
    let m = 1 << 20;
    for p in [INTL, CHINA] {
        assert_eq!(p.delta_output_limit(true, 0, 40), 64 * m);
        assert_eq!(p.delta_output_limit(true, 64 * m, 30), 64 * m);
    }
    assert_eq!(INTL.delta_output_limit(true, 64 * m + 4096, 30), 67_180_102);
    assert_eq!(
        CHINA.delta_output_limit(true, 64 * m + 4096, 30),
        67_112_960
    );
    assert_eq!(INTL.delta_output_limit(true, 65 * m, 31), 68_225_628);
    assert_eq!(CHINA.delta_output_limit(true, 65 * m, 31), 65 * m);
    assert_eq!(
        PatchProfile::TwinningRaw.delta_output_limit(true, 0, 40),
        i32::MAX as usize
    );
}
