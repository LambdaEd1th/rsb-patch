use super::*;
use rsb_patch::{
    PatchError,
    PatchProfile::{China, International, TwinningRaw},
};

#[test]
fn automatic_selection_matches_explicit_application_for_changes_and_copies() {
    let source = sample_archive();
    for target in [&source, &edit_sample(&source, b"changed")] {
        for profile in [International, TwinningRaw, China] {
            let patch =
                RsbPatch::create(&source, target, PatchCreateOptions::new(profile)).unwrap();
            let wire = patch.to_bytes().unwrap();
            let patch = RsbPatch::parse(&wire).unwrap();
            assert_eq!(patch.detect_profile(&source).unwrap(), profile);
            let (detected, output) = patch
                .apply_and_report_profile(&source, PatchApplyOptions::default())
                .unwrap();
            assert_eq!(detected, profile);
            assert_eq!(
                output,
                patch
                    .apply_to_archive(&source, PatchApplyOptions::new(profile))
                    .unwrap()
            );
        }
    }
}

#[test]
fn identical_dictionaries_need_explicit_selection_even_for_changed_targets() {
    let source = edit_with_flags(&sample_archive(), b"uncompressed", 0);
    let target = edit_sample(&source, b"compress this");
    for profile in [International, TwinningRaw] {
        let patch = RsbPatch::create(&source, &target, PatchCreateOptions::new(profile)).unwrap();
        assert!(matches!(
            patch.detect_profile(&source),
            Err(PatchError::AmbiguousProfile)
        ));
        assert!(matches!(
            patch.apply_to_archive(&source, PatchApplyOptions::automatic()),
            Err(PatchError::AmbiguousProfile)
        ));
        assert_eq!(
            patch
                .apply_to_archive(&source, PatchApplyOptions::new(profile))
                .unwrap(),
            target
        );
    }
}

#[test]
fn selection_skips_identical_packets_and_rejects_invalid_hashes() {
    let source = china_archive(b"flat", 3, 16);
    let intl = RsbPatch::create(&source, &source, PatchCreateOptions::default()).unwrap();
    let raw = RsbPatch::create(&source, &source, PatchCreateOptions::new(TwinningRaw)).unwrap();
    assert_eq!(intl.records[0].source_md5, raw.records[0].source_md5);
    assert_ne!(intl.records[1].source_md5, raw.records[1].source_md5);
    assert_eq!(intl.detect_profile(&source).unwrap(), International);
    assert_eq!(raw.detect_profile(&source).unwrap(), TwinningRaw);

    let mut mixed = raw;
    mixed.records[0].source_md5[0] ^= 1;
    assert!(matches!(
        mixed.detect_profile(&source),
        Err(PatchError::HashMismatch { .. })
    ));
}

#[test]
fn strict_is_never_a_wire_flag_or_an_integrity_bypass() {
    let source = sample_archive();
    let target = edit_sample(&source, b"updated");
    assert_eq!(PatchCreateOptions::default().profile, International);
    assert!(PatchCreateOptions::default().strict);
    assert!(PatchApplyOptions::default().strict);
    let loose = PatchCreateOptions {
        strict: false,
        ..Default::default()
    };
    let mut patch = RsbPatch::create(&source, &target, loose).unwrap();
    let strict = RsbPatch::create(&source, &target, PatchCreateOptions::default()).unwrap();
    assert_eq!(patch.to_bytes().unwrap(), strict.to_bytes().unwrap());
    let mut apply = PatchApplyOptions {
        strict: false,
        ..Default::default()
    };
    apply.max_archive_size = target.len() - 1;
    assert!(matches!(
        patch.apply_to_archive(&source, apply),
        Err(PatchError::ArchiveLimitExceeded { .. })
    ));
    apply.max_archive_size = target.len();
    apply.vcdiff.max_output_size = 1;
    assert!(matches!(
        patch.apply_to_archive(&source, apply),
        Err(PatchError::OutputLimitExceeded { limit: 1 })
    ));
    apply.vcdiff = PatchApplyOptions::default().vcdiff;
    patch.records[0].source_md5[0] ^= 1;
    for profile in [None, Some(International), Some(TwinningRaw)] {
        assert!(matches!(
            patch.apply_to_archive(&source, PatchApplyOptions { profile, ..apply }),
            Err(PatchError::HashMismatch { .. })
        ));
    }
}

#[test]
fn wrong_source_is_rejected_before_automatic_selection() {
    let source = sample_archive();
    for profile in [International, TwinningRaw, China] {
        let mut patch =
            RsbPatch::create(&source, &source, PatchCreateOptions::new(profile)).unwrap();
        patch.source_metadata_md5[0] ^= 1;
        assert!(matches!(
            patch.detect_profile(&source),
            Err(PatchError::HashMismatch { .. })
        ));
        assert!(matches!(
            patch.apply_to_archive(&source, PatchApplyOptions::default()),
            Err(PatchError::HashMismatch { .. })
        ));
    }
}

#[test]
fn only_international_delta_limits_depend_on_the_switch() {
    assert_eq!(
        International.delta_output_limit(false, 0, 0),
        i32::MAX as usize
    );
    assert_eq!(International.delta_output_limit(true, 0, 0), 64 << 20);
    assert_eq!(China.delta_output_limit(false, 0, 0), 64 << 20);
    assert_eq!(
        TwinningRaw.delta_output_limit(true, 0, 0),
        i32::MAX as usize
    );
}

#[test]
fn an_early_match_does_not_skip_later_packet_checks() {
    let source = china_archive(b"flat", 3, 16);
    // Put the compressed texture first. Its hash identifies the profile
    // before the damaged second record is encountered.
    let target = super::layout::swap_ranges(&source);
    let mut intl = RsbPatch::create(&source, &target, PatchCreateOptions::default()).unwrap();
    assert_eq!(intl.records[0].source_lookup_name, "Atlas");
    intl.records[1].source_md5[0] ^= 1;
    assert_eq!(intl.detect_profile(&source).unwrap(), International);
    for strict in [true, false] {
        assert!(
            matches!(intl.apply_to_archive(&source, PatchApplyOptions { strict, ..Default::default() }),
            Err(PatchError::HashMismatch { context, .. }) if context == "packet Sample_Common")
        );
    }
}

#[test]
fn empty_dictionaries_provide_no_profile_evidence() {
    let source = sample_archive();
    let mut patch = RsbPatch::create(&source, &source, PatchCreateOptions::default()).unwrap();
    patch.records.clear();
    assert!(matches!(
        patch.detect_profile(&source),
        Err(PatchError::AmbiguousProfile)
    ));
    patch.records.push(rsb_patch::PacketPatchRecord {
        source_lookup_name: "new".to_owned(),
        source_md5: rsb_patch::md5_hash(&[]),
        delta: Some(vec![0].into()),
    });
    assert!(matches!(
        patch.detect_profile(&source),
        Err(PatchError::AmbiguousProfile)
    ));
    let delta = patch.records[0].delta.take();
    assert!(matches!(
        patch.detect_profile(&source),
        Err(PatchError::InvalidArchive(_))
    ));
    patch.records[0].delta = delta;
    patch.records[0].source_md5[0] ^= 1;
    assert!(matches!(
        patch.detect_profile(&source),
        Err(PatchError::HashMismatch { .. })
    ));
}
