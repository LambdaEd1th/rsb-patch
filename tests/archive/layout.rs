use super::*;
use rsb_patch::PatchError;

fn rows(bytes: &[u8]) -> (RsbHeader, Vec<RsgRecord>) {
    let mut archive = Rsb::open(Cursor::new(bytes)).unwrap();
    let rows = archive.read_rsg_info().unwrap();
    (archive.header, rows)
}

pub(super) fn swap_ranges(bytes: &[u8]) -> Vec<u8> {
    let (h, rows) = rows(bytes);
    assert_eq!(rows[0].rsg_length, rows[1].rsg_length);
    let mut target = bytes.to_vec();
    for (index, row) in rows.iter().enumerate() {
        let mut moved = row.clone();
        moved.rsg_offset = rows[1 - index].rsg_offset;
        h.update_packet_range(&mut target, index, &moved).unwrap();
        let pos = moved.rsg_offset as usize;
        let old = row.rsg_offset as usize;
        let size = row.rsg_length as usize;
        target[pos..pos + size].copy_from_slice(&bytes[old..old + size]);
    }
    target
}

#[test]
fn equal_size_packets_follow_physical_offsets_and_reject_table_order() {
    let source = china_archive(b"unchanged", 1, 16);
    for bytes in [source.clone(), china_archive(b"changed", 2, 16)] {
        let target = swap_ranges(&bytes);
        for profile in [PatchProfile::International, PatchProfile::China] {
            let patch =
                RsbPatch::create(&source, &target, PatchCreateOptions::new(profile)).unwrap();
            assert_eq!(patch.records[0].source_lookup_name, "Atlas");
            let wire = patch.to_bytes().unwrap();
            let mut parsed = RsbPatch::parse(&wire).unwrap();
            let apply = PatchApplyOptions::new(profile);
            assert!(parsed.apply_to_archive(&source, apply).unwrap() == target);
            parsed.records.swap(0, 1);
            assert!(matches!(
                parsed.apply_to_archive(&source, apply),
                Err(PatchError::PacketNameMismatch { .. })
            ));
        }
        let patch = RsbPatch::create(
            &source,
            &target,
            PatchCreateOptions::new(PatchProfile::TwinningRaw),
        )
        .unwrap();
        let out = patch
            .apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::TwinningRaw))
            .unwrap();
        assert!(out == bytes);
    }
}

#[test]
fn detects_holes_overlaps_and_extra_data_before_serializing() {
    let source = china_archive(b"test", 3, 16);
    let (h, rows) = rows(&source);
    let mut hole = source.clone();
    let mut row = rows[1].clone();
    hole.splice(row.rsg_offset as usize..row.rsg_offset as usize, [0; 4096]);
    row.rsg_offset += 4096;
    h.update_packet_range(&mut hole, 1, &row).unwrap();
    let mut overlap = source.clone();
    row.rsg_offset = rows[0].rsg_offset;
    h.update_packet_range(&mut overlap, 1, &row).unwrap();
    let mut trailing = source.clone();
    trailing.extend_from_slice(b"unrepresented");
    for invalid in [&hole, &overlap, &trailing] {
        assert!(RsbPatch::create(&source, invalid, PatchCreateOptions::default()).is_err());
    }
    let mut patch = RsbPatch::create(&source, &source, PatchCreateOptions::default()).unwrap();
    patch.declared_target_size = hole.len() as u64;
    let n = h.information_section_size as usize;
    patch.metadata_delta = Some(
        rsb_patch::vcdiff::encode(&source[..n], &hole[..n])
            .unwrap()
            .into(),
    );
    assert!(
        patch
            .apply_to_archive(&source, PatchApplyOptions::default())
            .is_err()
    );
}

#[test]
fn archive_and_delta_limits_are_independent_of_header_lengths() {
    let source = sample_archive();
    let target = edit_sample(&source, b"modified");
    let mut p = RsbPatch::create(&source, &target, PatchCreateOptions::default()).unwrap();
    let mut small = PatchApplyOptions {
        max_archive_size: target.len() - 1,
        ..Default::default()
    };
    assert!(matches!(
        p.apply_to_archive(&source, small),
        Err(PatchError::ArchiveLimitExceeded { .. })
    ));
    small.max_archive_size = target.len();
    assert!(p.apply_to_archive(&source, small).unwrap() == target);
    small.vcdiff = rsb_patch::vcdiff::DecodeOptions::new(1);
    assert!(matches!(
        p.apply_to_archive(&source, small),
        Err(PatchError::OutputLimitExceeded { .. })
    ));
    p.declared_target_size = u64::MAX;
    assert!(matches!(
        p.apply_to_archive(&source, PatchApplyOptions::default()),
        Err(PatchError::ArchiveLimitExceeded { .. })
    ));
}

#[test]
fn client_padding_is_only_written_after_the_last_packet() {
    let mut source = sample_archive();
    let (h, rows) = rows(&source);
    let mut packet = rows[0].clone();
    packet.rsg_length -= 2049;
    h.update_packet_range(&mut source, 0, &packet).unwrap();
    source.truncate(source.len() - 2049);
    let mut target = source.clone();
    target.push(0);
    let profile = PatchProfile::International;
    let p = RsbPatch::create(&source, &target, PatchCreateOptions::new(profile)).unwrap();
    assert!(
        p.apply_to_archive(&source, PatchApplyOptions::new(profile))
            .unwrap()
            == target
    );
    let relaxed = PatchCreateOptions {
        strict: false,
        ..Default::default()
    };
    assert!(RsbPatch::create(&source, &source, PatchCreateOptions::default()).is_err());
    let unpadded = RsbPatch::create(&source, &source, relaxed).unwrap();
    assert!(
        unpadded
            .apply_to_archive(&source, PatchApplyOptions::new(profile))
            .is_err()
    );
    assert_eq!(
        unpadded
            .apply_to_archive(
                &source,
                PatchApplyOptions {
                    strict: false,
                    ..PatchApplyOptions::new(profile)
                }
            )
            .unwrap(),
        source
    );
    assert!(
        RsbPatch::create(
            &source,
            &source,
            PatchCreateOptions {
                profile: PatchProfile::China,
                ..relaxed
            }
        )
        .is_err()
    );
    assert_eq!(target.len() % 4096, 2048);
    *target.last_mut().unwrap() = 1;
    assert!(RsbPatch::create(&source, &target, PatchCreateOptions::new(profile)).is_err());
}

#[test]
fn case_only_rename_reuses_exact_source_spelling() {
    let source = sample_archive();
    let (h, rows) = rows(&source);
    let mut target = source.clone();
    let pos = h.packet_table_offset as usize;
    target[pos..pos + 128].make_ascii_uppercase();
    let mut p = RsbPatch::create(
        &source,
        &target,
        PatchCreateOptions::new(PatchProfile::International),
    )
    .unwrap();
    assert_eq!(p.records[0].source_lookup_name, rows[0].name);
    assert!(p.records[0].delta.is_none());
    assert!(
        p.apply_to_archive(&source, PatchApplyOptions::new(PatchProfile::International))
            .unwrap()
            == target
    );
    p.records[0].source_lookup_name.make_ascii_uppercase();
    assert!(
        p.apply_to_archive(&source, PatchApplyOptions::default())
            .is_err()
    );
}

#[test]
fn folded_collisions_never_select_an_arbitrary_source() {
    let mut src = china_archive(b"general", 8, 16);
    let (h, _) = rows(&src);
    let a = h.packet_table_offset as usize;
    let b = a + h.packet_record_stride as usize;
    src[a..a + 128].fill(0);
    src[a..a + 5].copy_from_slice(b"ATLAS");
    let mut target = src.clone();
    target[b..b + 5].copy_from_slice(b"atlas");
    let patch = RsbPatch::create(&src, &target, PatchCreateOptions::default()).unwrap();
    assert_eq!(patch.records[1].source_lookup_name, "atlas");
    assert!(patch.records[1].delta.is_some());
    assert!(matches!(
        patch.detect_profile(&src),
        Err(PatchError::AmbiguousProfile)
    ));
    assert!(
        patch
            .apply_to_archive(&src, PatchApplyOptions::new(PatchProfile::International))
            .unwrap()
            == target
    );
}

#[test]
fn only_relaxed_international_allows_full_width_names_in_client_patches() {
    let mut s = sample_archive();
    let (h, _) = rows(&s);
    let pos = h.packet_table_offset as usize;
    s[pos..pos + 127].fill(0xc9);
    s[pos + 127] = 0;
    for profile in [PatchProfile::International, PatchProfile::China] {
        let p = RsbPatch::create(&s, &s, PatchCreateOptions::new(profile)).unwrap();
        let bytes = p.to_bytes().unwrap();
        let parsed = RsbPatch::parse(&bytes).unwrap();
        assert_eq!(parsed.records[0].source_lookup_name, "É".repeat(127));
        assert_eq!(
            parsed
                .apply_to_archive(&s, PatchApplyOptions::new(profile))
                .unwrap(),
            s
        );
    }
    s[pos..pos + 128].fill(b'A');
    let p = RsbPatch::create(
        &s,
        &s,
        PatchCreateOptions {
            strict: false,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(p.records[0].source_lookup_name.len(), 128);
    let wire = p.to_bytes().unwrap();
    let p = RsbPatch::parse(&wire).unwrap();
    assert_eq!(p.detect_profile(&s).unwrap(), PatchProfile::International);
    assert!(matches!(
        p.apply_to_archive(&s, PatchApplyOptions::default()),
        Err(PatchError::MissingNameTerminator { .. })
    ));
    assert_eq!(
        p.apply_to_archive(
            &s,
            PatchApplyOptions {
                strict: false,
                ..Default::default()
            }
        )
        .unwrap(),
        s
    );
    assert!(matches!(
        RsbPatch::create(
            &s,
            &s,
            PatchCreateOptions {
                profile: PatchProfile::China,
                strict: false,
                ..Default::default()
            }
        ),
        Err(PatchError::MissingNameTerminator { .. })
    ));
    for profile in [PatchProfile::International, PatchProfile::China] {
        assert!(matches!(
            RsbPatch::create(&s, &s, PatchCreateOptions::new(profile)),
            Err(PatchError::MissingNameTerminator { .. })
        ));
    }
}

#[test]
fn duplicate_names_are_rejected_in_both_directories() {
    let source = china_archive(b"test", 3, 16);
    let (header, _) = rows(&source);
    let mut duplicate = source.clone();
    let start = header.packet_table_offset as usize;
    let next = start + header.packet_record_stride as usize;
    duplicate.copy_within(start..start + 128, next);
    for (from, to) in [(&source, &duplicate), (&duplicate, &source)] {
        assert!(RsbPatch::create(from, to, PatchCreateOptions::default()).is_err());
    }
}

#[test]
fn a_new_packet_cannot_be_copied_from_a_missing_dictionary() {
    let source = sample_archive();
    let target = china_archive(b"test", 3, 16);
    let mut p = RsbPatch::create(&source, &target, PatchCreateOptions::default()).unwrap();
    let new_packet = &mut p.records[1];
    assert_eq!(new_packet.source_md5, rsb_patch::md5_hash(&[]));
    assert!(new_packet.delta.take().is_some());
    assert!(matches!(
        p.apply_to_archive(&source, PatchApplyOptions::default()),
        Err(PatchError::InvalidArchive(message)) if message.contains("missing source")
    ));
}
