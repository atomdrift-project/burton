//! End-to-end tests of the guarantees a caller relies on.
//!
//! Every one of these is a way a bundle can be wrong. In all of them the
//! required outcome is the same: nothing is skipped.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use burton::{
    Artifact, Decision, KeySets, LoadError, Lookup, MANIFEST_FILE, ManifestError, OpenError,
    Record, Tier, read_manifest, write_bundle,
};

const SCHEME: &str = "test/v1";

const BLESSED: &str = "pkg:npm/left-pad@1.3.0";
const CATALOGUED: &str = "pkg:npm/evil@6.6.6";

fn digest(tag: u8) -> [u8; 32] {
    let mut d = [0u8; 32];
    d[0] = tag;
    d
}

/// A bundle where digest 1 and `BLESSED` are good, digest 2 and `CATALOGUED`
/// are bad, and digest 3 is a lone sighting.
fn publish(dir: &Path) {
    let mut sets = KeySets::new();
    sets.insert(
        Tier::Good,
        Record {
            purl: Some(BLESSED.to_owned()),
            sha256: Some(digest(1)),
        },
    );
    sets.insert(
        Tier::Bad,
        Record {
            purl: Some(CATALOGUED.to_owned()),
            sha256: Some(digest(2)),
        },
    );
    sets.insert(Tier::SightedSuspicious, Record::sha256(digest(3)));
    write_bundle(dir, &sets.into_filters(1e-9), "2026-08-31", SCHEME).unwrap();
}

fn publish_one(dir: &Path, tier: Tier, record: Record) {
    let mut sets = KeySets::new();
    sets.insert(tier, record);
    write_bundle(dir, &sets.into_filters(1e-9), "2026-08-31", SCHEME).unwrap();
}

fn open(dir: &Path) -> Lookup {
    Lookup::open(dir, SCHEME).unwrap()
}

/// Rewrite the manifest in `dir` through `edit`.
fn edit_manifest(dir: &Path, edit: impl FnOnce(&mut burton::Manifest)) {
    let mut manifest = read_manifest(dir).unwrap().unwrap();
    edit(&mut manifest);
    std::fs::write(dir.join(MANIFEST_FILE), toml::to_string(&manifest).unwrap()).unwrap();
}

#[test]
fn a_complete_bundle_blesses_what_it_should() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());

    assert!(lk.is_active());
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));
    assert!(lk.may_skip(&Artifact::purl(BLESSED)));
    // Both keys agree, which is the strongest form of the question.
    assert!(lk.may_skip(&Artifact::purl(BLESSED).and_sha256(&digest(1))));

    assert_eq!(lk.decide(&Artifact::sha256(&digest(2))), Decision::KnownBad);
    assert_eq!(
        lk.decide(&Artifact::sha256(&digest(3))),
        Decision::SightedSuspicious
    );
    assert_eq!(lk.decide(&Artifact::sha256(&digest(9))), Decision::Unknown);
}

#[test]
fn a_blessed_digest_alone_does_not_carry_an_unknown_coordinate() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());

    // This is the grinding defence. The digest is blessed, but the caller also
    // knows a coordinate, and that coordinate was never blessed. An attacker
    // who ground a digest into the good filter's false-positive set still has
    // to own a blessed package name.
    let blessed = digest(1);
    let ground = Artifact::sha256(&blessed).and_purl("pkg:npm/attacker-owned@1.0.0");
    assert!(!lk.may_skip(&ground));
    assert_eq!(lk.decide(&ground), Decision::Unknown);
}

#[test]
fn keys_that_disagree_are_a_conflict() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());

    let catalogued = digest(2);
    let mixed = Artifact::purl(BLESSED).and_sha256(&catalogued);
    assert_eq!(lk.decide(&mixed), Decision::Conflicted);
    assert!(!lk.may_skip(&mixed));
}

/// Every filter is read, so a claim in any tier is found even when another
/// tier also claims the artifact, and the worst one is reported.
#[test]
fn every_tier_is_consulted_and_the_worst_claim_wins() {
    let dir = tempfile::tempdir().unwrap();
    let mut sets = KeySets::new();
    for tier in [Tier::Bad, Tier::SightedHostile, Tier::SightedSuspicious] {
        sets.insert(tier, Record::sha256(digest(1)));
    }
    sets.insert(Tier::SightedHostile, Record::sha256(digest(2)));
    sets.insert(Tier::SightedSuspicious, Record::sha256(digest(2)));
    write_bundle(dir.path(), &sets.into_filters(1e-9), "2026-08-31", SCHEME).unwrap();
    let lk = open(dir.path());

    assert_eq!(lk.decide(&Artifact::sha256(&digest(1))), Decision::KnownBad);
    assert_eq!(
        lk.decide(&Artifact::sha256(&digest(2))),
        Decision::SightedHostile
    );
}

#[test]
fn a_missing_filter_fails_the_whole_open() {
    for victim in [
        "sha256-bad.adbl",
        "sha256-sighted-suspicious.adbl",
        "purl-good.adbl",
    ] {
        let dir = tempfile::tempdir().unwrap();
        publish(dir.path());
        std::fs::remove_file(dir.path().join(victim)).unwrap();

        let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
        assert!(
            matches!(&err, OpenError::Io { path, source }
                if path.ends_with(victim) && source.kind() == std::io::ErrorKind::NotFound),
            "{victim}: {err:?}"
        );
        assert!(err.to_string().contains(victim), "{err}");
        assert!(std::error::Error::source(&err).is_some());
    }
    // And the fallback a caller is told to use skips nothing.
    assert!(!Lookup::empty().may_skip(&Artifact::sha256(&digest(1))));
}

#[test]
fn a_corrupt_filter_fails_the_whole_open() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let victim = dir.path().join("sha256-sighted-hostile.adbl");
    let mut bytes = std::fs::read(&victim).unwrap();
    bytes.truncate(bytes.len() - 1);
    std::fs::write(&victim, bytes).unwrap();

    let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
    assert!(
        matches!(&err, OpenError::Invalid { file, source: LoadError::Truncated }
            if file == "sha256-sighted-hostile.adbl"),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("sha256-sighted-hostile.adbl"),
        "{err}"
    );
}

#[test]
fn a_filter_under_the_wrong_name_fails_the_whole_open() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    // Swap the bad filter's contents into the good filter's file. Nothing about
    // the bytes is invalid; only the name is a lie.
    let bad = std::fs::read(dir.path().join("sha256-bad.adbl")).unwrap();
    std::fs::write(dir.path().join("sha256-good.adbl"), bad).unwrap();

    let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
    assert!(
        matches!(&err, OpenError::Mislabelled { file, claims }
            if file == "sha256-good.adbl" && claims == "sha256-bad"),
        "{err:?}"
    );
}

/// A manifest is untrusted input: its file names must not reach outside the
/// bundle directory, however valid the file they point at.
#[test]
fn a_manifest_cannot_point_outside_its_directory() {
    let root = tempfile::tempdir().unwrap();
    let (bundle, other) = (root.path().join("bundle"), root.path().join("other"));
    std::fs::create_dir(&bundle).unwrap();
    std::fs::create_dir(&other).unwrap();
    publish(&bundle);
    publish(&other);

    let absolute = other.join("sha256-good.adbl").to_str().unwrap().to_owned();
    for file in ["../other/sha256-good.adbl", absolute.as_str(), "..", ""] {
        edit_manifest(&bundle, |m| {
            m.filter.get_mut("sha256-good").unwrap().file = file.to_owned();
        });
        let err = Lookup::open(&bundle, SCHEME).unwrap_err();
        assert!(
            matches!(&err, OpenError::UnsafePath { file: f } if f == file),
            "{file}: {err:?}"
        );
    }
}

/// A content-addressed file name is still a bare name, and opens.
#[test]
fn a_manifest_may_name_files_however_it_likes_within_its_directory() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    std::fs::rename(
        dir.path().join("sha256-good.adbl"),
        dir.path().join("sha256-good-0123abcd.adbl"),
    )
    .unwrap();
    edit_manifest(dir.path(), |m| {
        m.filter.get_mut("sha256-good").unwrap().file = "sha256-good-0123abcd.adbl".to_owned();
    });
    assert!(open(dir.path()).may_skip(&Artifact::sha256(&digest(1))));
}

#[test]
fn a_manifest_of_another_schema_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    edit_manifest(dir.path(), |m| m.schema = 99);
    let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
    assert!(
        matches!(
            err,
            OpenError::Manifest(ManifestError::Schema { found: 99, .. })
        ),
        "{err:?}"
    );
}

/// A filter from another format version — such as the 1 and 2 that
/// pre-release builds published — is refused, even under a manifest this
/// build reads: old filters never mix into a new bundle.
#[test]
fn a_filter_of_another_format_version_is_refused() {
    for old in [1u16, 2] {
        let dir = tempfile::tempdir().unwrap();
        publish(dir.path());
        let victim = dir.path().join("purl-bad.adbl");
        let mut bytes = std::fs::read(&victim).unwrap();
        bytes[4..6].copy_from_slice(&old.to_le_bytes());
        std::fs::write(&victim, bytes).unwrap();

        let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
        assert!(
            matches!(&err, OpenError::Invalid { file, source: LoadError::UnsupportedVersion(v) }
                if file == "purl-bad.adbl" && *v == old),
            "{err:?}"
        );
    }
}

/// A publisher's provenance rides along without affecting the bundle.
#[test]
fn a_bundle_with_provenance_opens_and_decides_as_without() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    edit_manifest(dir.path(), |m| {
        m.provenance = toml::from_str("release = \"2026.09.1\"\nfp = 1e-9\n").unwrap();
    });
    let lk = open(dir.path());
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));
    assert_eq!(lk.decide(&Artifact::sha256(&digest(2))), Decision::KnownBad);
    let m = read_manifest(dir.path()).unwrap().unwrap();
    assert_eq!(
        m.provenance.get("release").and_then(toml::Value::as_str),
        Some("2026.09.1")
    );
}

#[test]
fn a_bundle_from_a_different_key_scheme_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());

    let err = Lookup::open(dir.path(), "some-other-scheme/v9").unwrap_err();
    assert!(err.to_string().contains("some-other-scheme/v9"), "{err}");
    let OpenError::KeyScheme { expected, found } = err else {
        panic!("expected a key scheme error, got {err:?}");
    };
    assert_eq!(found, SCHEME);
    assert_eq!(expected, "some-other-scheme/v9");
}

/// A bundle that names no scheme would match any caller's, so it does not
/// open under any.
#[test]
fn a_bundle_that_names_no_scheme_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let path = dir.path().join(MANIFEST_FILE);
    let text = std::fs::read_to_string(&path).unwrap();
    let stripped: String = text
        .lines()
        .filter(|line| !line.starts_with("key_scheme"))
        .flat_map(|line| [line, "\n"])
        .collect();
    assert_ne!(stripped, text, "the manifest should have named a scheme");
    std::fs::write(&path, stripped).unwrap();

    for scheme in [SCHEME, "anything-at-all"] {
        let err = Lookup::open(dir.path(), scheme).unwrap_err();
        assert!(
            matches!(err, OpenError::Manifest(ManifestError::Parse { .. })),
            "{err:?}"
        );
    }
}

#[test]
fn an_open_lookup_reports_its_scheme() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    assert_eq!(open(dir.path()).key_scheme(), Some(SCHEME));
    assert_eq!(Lookup::empty().key_scheme(), None);
}

#[test]
fn a_missing_manifest_is_not_a_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
    assert!(
        matches!(&err, OpenError::Manifest(ManifestError::Io { path, .. })
            if path.ends_with(MANIFEST_FILE)),
        "{err:?}"
    );
}

#[test]
fn an_unparseable_manifest_is_not_a_bundle() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    std::fs::write(dir.path().join(MANIFEST_FILE), "this is not toml {{{").unwrap();
    let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
    assert!(
        matches!(err, OpenError::Manifest(ManifestError::Parse { .. })),
        "{err:?}"
    );
    assert!(std::error::Error::source(&err).is_some());
}

/// A manifest that leaves a slot out does not open. Without `bad` a blessing
/// could not be revoked; without a `sighted` filter its claims would vanish
/// silently.
#[test]
fn a_manifest_missing_any_filter_is_refused() {
    for victim in ["sha256-bad", "purl-sighted-suspicious", "sha256-good"] {
        let dir = tempfile::tempdir().unwrap();
        publish(dir.path());
        edit_manifest(dir.path(), |m| {
            m.filter.remove(victim);
        });

        let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
        assert!(
            matches!(&err, OpenError::Missing { stem } if stem == victim),
            "{victim}: {err:?}"
        );
        assert!(err.to_string().contains(victim), "{err}");
    }
}

/// An entry for a slot this build does not have may carry claims it would
/// ignore, so the bundle does not open.
#[test]
fn a_manifest_naming_an_unknown_filter_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    edit_manifest(dir.path(), |m| {
        let entry = m.filter["sha256-bad"].clone();
        m.filter.insert("sha256-sighted-novel".to_owned(), entry);
    });
    let err = Lookup::open(dir.path(), SCHEME).unwrap_err();
    assert!(
        matches!(&err, OpenError::UnknownFilter { stem } if stem == "sha256-sighted-novel"),
        "{err:?}"
    );
}

#[test]
fn a_bundle_never_loses_a_key_it_holds() {
    let dir = tempfile::tempdir().unwrap();
    let mut sets = KeySets::new();
    let purls: Vec<String> = (0..2_000).map(|i| format!("pkg:npm/p{i}@1.0.0")).collect();
    for (i, purl) in purls.iter().enumerate() {
        sets.insert(
            Tier::Good,
            Record {
                purl: Some(purl.clone()),
                sha256: Some(digest(u8::try_from(i % 251).unwrap())),
            },
        );
    }
    write_bundle(dir.path(), &sets.into_filters(1e-9), "2026-08-31", SCHEME).unwrap();

    let lk = open(dir.path());
    for purl in &purls {
        assert!(lk.may_skip(&Artifact::purl(purl)), "lost {purl}");
    }
}

#[test]
fn an_empty_bundle_opens_and_skips_nothing() {
    let dir = tempfile::tempdir().unwrap();
    write_bundle(
        dir.path(),
        &KeySets::new().into_filters(1e-9),
        "2026-08-31",
        SCHEME,
    )
    .unwrap();

    let lk = open(dir.path());
    assert!(lk.is_active(), "the filters exist, they are just empty");
    assert_eq!(lk.key_count(), 0);
    assert!(!lk.may_skip(&Artifact::sha256(&digest(1))));
    assert!(!lk.may_skip(&Artifact::purl("pkg:npm/anything@1")));
}

#[test]
fn many_threads_agree_with_one() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());

    let blessed = digest(1);
    let catalogued = digest(2);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                for _ in 0..2_000 {
                    assert!(lk.may_skip(&Artifact::sha256(&blessed)));
                    assert_eq!(
                        lk.decide(&Artifact::sha256(&catalogued)),
                        Decision::KnownBad
                    );
                    assert!(!lk.may_skip(&Artifact::sha256(&digest(200))));
                }
            });
        }
    });
}

/// A bundle that contradicts itself: the same digest blessed *and* catalogued.
///
/// Build-time subtraction makes this impossible within one build, so reaching
/// it means the files on disk came from different ones. The rule still has to
/// hold, and it must never resolve to a skip.
#[test]
fn a_self_contradictory_bundle_conflicts_rather_than_blesses() {
    let both = digest(1);

    // Two bundles built separately, one blessing and one cataloguing the same key.
    let blessed = tempfile::tempdir().unwrap();
    publish_one(blessed.path(), Tier::Good, Record::sha256(both));
    let catalogued = tempfile::tempdir().unwrap();
    publish_one(catalogued.path(), Tier::Bad, Record::sha256(both));

    // Splice the second bundle's bad filter over the first's, as filters built
    // at different times and shipped together would be.
    std::fs::copy(
        catalogued.path().join("sha256-bad.adbl"),
        blessed.path().join("sha256-bad.adbl"),
    )
    .unwrap();

    let lk = open(blessed.path());
    assert_eq!(lk.decide(&Artifact::sha256(&both)), Decision::Conflicted);
    assert!(!lk.may_skip(&Artifact::sha256(&both)));
}

/// A bundle whose directory is moved away while open has no manifest in
/// place, so it decides nothing: nothing is blessed or convicted.
#[test]
fn a_bundle_moved_away_while_open_decides_nothing() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("bundle");
    std::fs::create_dir(&dir).unwrap();
    publish(&dir);
    let lk = open(&dir);
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));

    std::fs::rename(&dir, root.path().join("old")).unwrap();
    for tag in [1, 2] {
        assert_eq!(
            lk.decide(&Artifact::sha256(&digest(tag))),
            Decision::Unavailable
        );
    }
}

/// A filter that cannot be read blesses nothing, but cannot erase what the
/// filters that can be read say — for its own key or for another.
#[test]
fn an_unreadable_filter_does_not_erase_a_claim() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());
    // Emptied in place, so a held handle sees it too.
    std::fs::write(dir.path().join("purl-good.adbl"), b"").unwrap();
    std::fs::write(dir.path().join("sha256-sighted-hostile.adbl"), b"").unwrap();

    // The purl's own good filter is unreadable, and its bad filter still convicts.
    assert_eq!(lk.decide(&Artifact::purl(CATALOGUED)), Decision::KnownBad);
    // A digest blessed by a readable filter is not blessed with one missing.
    assert_eq!(
        lk.decide(&Artifact::sha256(&digest(1))),
        Decision::Unavailable
    );
    assert_eq!(
        lk.decide(&Artifact::sha256(&digest(9))),
        Decision::Unavailable
    );
    // One key's broken filters do not hide the other key's claim.
    assert_eq!(
        lk.decide(&Artifact::purl(BLESSED).and_sha256(&digest(2))),
        Decision::KnownBad
    );
    assert_eq!(
        lk.decide(&Artifact::purl(CATALOGUED).and_sha256(&digest(9))),
        Decision::KnownBad
    );
}

/// A bundle replaced while open is read as the replacement: a revocation it
/// carries takes effect without reopening.
#[test]
fn a_revocation_installed_while_open_is_honored() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));

    publish_one(dir.path(), Tier::Bad, Record::sha256(digest(1)));
    assert!(!lk.may_skip(&Artifact::sha256(&digest(1))));
    assert!(lk.decide(&Artifact::sha256(&digest(1))).is_adverse());
}

/// Where filters are reopened for every decision, a file that changes tier
/// after open is no longer the filter its slot names, so it decides nothing
/// rather than blessing from the wrong pool. On Unix the open handle is read
/// instead, and files must be replaced by rename, never rewritten in place.
#[cfg(not(unix))]
#[test]
fn a_filter_relabelled_while_open_decides_nothing() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());

    let bad = std::fs::read(dir.path().join("sha256-bad.adbl")).unwrap();
    std::fs::write(dir.path().join("sha256-good.adbl"), bad).unwrap();
    assert_eq!(
        lk.decide(&Artifact::sha256(&digest(1))),
        Decision::Unavailable
    );
}

/// A filter renamed over while the bundle is open, the way every writer
/// replaces files, leaves the open build intact: its held handle still reads
/// the file it opened.
#[cfg(unix)]
#[test]
fn a_filter_renamed_over_while_open_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());

    let staged = dir.path().join("staged.adbl");
    std::fs::copy(dir.path().join("sha256-bad.adbl"), &staged).unwrap();
    std::fs::rename(&staged, dir.path().join("sha256-good.adbl")).unwrap();
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));
    assert_eq!(lk.decide(&Artifact::sha256(&digest(2))), Decision::KnownBad);
}

/// An open bundle answers from the build it opened until the manifest is
/// replaced, so filters deleted or swapped under it one at a time cannot mix
/// two builds into one decision.
#[cfg(unix)]
#[test]
fn filters_removed_under_an_unchanged_manifest_still_answer_from_the_build_opened() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "adbl") {
            std::fs::remove_file(path).unwrap();
        }
    }
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));
    assert_eq!(lk.decide(&Artifact::sha256(&digest(2))), Decision::KnownBad);
}

/// A replacement that will not open decides nothing, and is retried: once a
/// good bundle is in place again, decisions resume without reopening.
#[test]
fn a_broken_replacement_is_unavailable_until_it_is_fixed() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());
    let manifest = std::fs::read(dir.path().join(MANIFEST_FILE)).unwrap();

    std::fs::write(dir.path().join(MANIFEST_FILE), "schema = 99").unwrap();
    for tag in [1, 2, 9] {
        assert_eq!(
            lk.decide(&Artifact::sha256(&digest(tag))),
            Decision::Unavailable
        );
    }

    std::fs::write(dir.path().join(MANIFEST_FILE), manifest).unwrap();
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));
    assert_eq!(lk.decide(&Artifact::sha256(&digest(2))), Decision::KnownBad);
}

/// What decisions only report as `Unavailable`, refresh explains.
#[test]
fn refresh_says_why_a_replacement_will_not_open() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    let lk = open(dir.path());
    lk.refresh().unwrap();

    let path = dir.path().join(MANIFEST_FILE);
    let manifest = std::fs::read(&path).unwrap();
    std::fs::write(&path, "schema = 99").unwrap();
    let err = lk.refresh().unwrap_err();
    assert!(
        matches!(
            err,
            OpenError::Manifest(ManifestError::Schema { found: 99, .. })
        ),
        "{err:?}"
    );
    assert_eq!(
        lk.decide(&Artifact::sha256(&digest(1))),
        Decision::Unavailable
    );

    std::fs::write(&path, manifest).unwrap();
    lk.refresh().unwrap();
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));

    std::fs::remove_file(&path).unwrap();
    let err = lk.refresh().unwrap_err();
    assert!(
        matches!(&err, OpenError::Manifest(ManifestError::Io { path, .. })
            if path.ends_with(MANIFEST_FILE)),
        "{err:?}"
    );

    Lookup::empty().refresh().unwrap();
}

/// Swap in, under the bundle `lk` has open, one that catalogues digest 1 but
/// whose `purl-bad` filter has not landed yet. Returns where that filter is
/// waiting.
fn swap_in_incomplete(root: &Path, live: &Path) -> PathBuf {
    let staged = root.join("staged");
    std::fs::create_dir(&staged).unwrap();
    publish_one(&staged, Tier::Bad, Record::sha256(digest(1)));
    let waiting = root.join("purl-bad.adbl");
    std::fs::rename(staged.join("purl-bad.adbl"), &waiting).unwrap();
    std::fs::rename(live, root.join("old")).unwrap();
    std::fs::rename(&staged, live).unwrap();
    waiting
}

/// A replacement that fails to open is not retried on every decision. With
/// its manifest unchanged, it is retried after a second, or at once by
/// refresh.
#[test]
fn a_replacement_completed_in_place_is_picked_up_on_retry() {
    for retry_now in [true, false] {
        let root = tempfile::tempdir().unwrap();
        let live = root.path().join("bundle");
        std::fs::create_dir(&live).unwrap();
        publish(&live);
        let lk = open(&live);
        assert!(lk.may_skip(&Artifact::sha256(&digest(1))));

        let waiting = swap_in_incomplete(root.path(), &live);
        assert_eq!(
            lk.decide(&Artifact::sha256(&digest(1))),
            Decision::Unavailable
        );
        std::fs::rename(waiting, live.join("purl-bad.adbl")).unwrap();
        // The file is in place, but this manifest failed moments ago.
        assert_eq!(
            lk.decide(&Artifact::sha256(&digest(1))),
            Decision::Unavailable
        );

        if retry_now {
            lk.refresh().unwrap();
        } else {
            std::thread::sleep(std::time::Duration::from_millis(1_100));
        }
        assert_eq!(lk.decide(&Artifact::sha256(&digest(1))), Decision::KnownBad);
    }
}

/// A bundle swapped in as a whole directory, as an installer does it, is
/// picked up by an open lookup.
#[test]
fn a_directory_swapped_in_while_open_is_read_as_the_replacement() {
    let root = tempfile::tempdir().unwrap();
    let live = root.path().join("bundle");
    std::fs::create_dir(&live).unwrap();
    publish(&live);
    let lk = open(&live);
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));

    let staged = root.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    publish_one(&staged, Tier::Bad, Record::sha256(digest(1)));
    std::fs::rename(&live, root.path().join("old")).unwrap();
    std::fs::rename(&staged, &live).unwrap();

    assert_eq!(lk.decide(&Artifact::sha256(&digest(1))), Decision::KnownBad);
}

/// Opening a FIFO blocks until something writes to it, so one planted in a
/// bundle would hang every decision. It is refused, like a directory.
#[cfg(unix)]
#[test]
fn a_fifo_in_a_bundle_is_refused_not_waited_on() {
    for victim in [MANIFEST_FILE, "sha256-bad.adbl"] {
        let dir = tempfile::tempdir().unwrap();
        publish(dir.path());
        let path = dir.path().join(victim);
        std::fs::remove_file(&path).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&path).status();
        assert!(made.unwrap().success());

        // Opened on a thread of its own, so a regression fails, not hangs.
        let (tx, rx) = std::sync::mpsc::channel();
        let bundle = dir.path().to_owned();
        std::thread::spawn(move || tx.send(Lookup::open(bundle, SCHEME).map(drop)));
        let opened = rx.recv_timeout(std::time::Duration::from_secs(10));
        let err = opened.expect("open blocked on a FIFO").unwrap_err();
        assert!(
            err.to_string().contains("not a regular file"),
            "{victim}: {err}"
        );
    }
}

/// A replacement can match the old manifest's length, inode, and modification
/// time: a reproducible archive fixes times, and a freed inode is reused. A
/// revocation it carries must still take effect.
#[cfg(unix)]
#[test]
fn a_replacement_with_the_same_length_and_time_is_noticed() {
    let (live, next) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    publish_one(live.path(), Tier::Good, Record::sha256(digest(1)));
    publish_one(next.path(), Tier::Bad, Record::sha256(digest(1)));
    let manifest = live.path().join(MANIFEST_FILE);
    let before = std::fs::metadata(&manifest).unwrap();
    let lk = open(live.path());
    assert!(lk.may_skip(&Artifact::sha256(&digest(1))));

    for name in ["sha256-good.adbl", "sha256-bad.adbl"] {
        std::fs::rename(next.path().join(name), live.path().join(name)).unwrap();
    }
    // Written in place to keep the inode, with the old time put back.
    let text = std::fs::read(next.path().join(MANIFEST_FILE)).unwrap();
    std::fs::write(&manifest, text).unwrap();
    let file = std::fs::File::options().write(true).open(&manifest);
    let file = file.unwrap();
    file.set_modified(before.modified().unwrap()).unwrap();
    let after = std::fs::metadata(&manifest).unwrap();
    assert_eq!(after.len(), before.len());
    assert_eq!(after.modified().unwrap(), before.modified().unwrap());

    assert_eq!(lk.decide(&Artifact::sha256(&digest(1))), Decision::KnownBad);
}

/// Errors are printed to terminals and logs. What a manifest says must not
/// reach them as escape sequences, nor start a line that reads as another
/// record.
#[test]
fn errors_do_not_carry_control_characters_from_a_manifest() {
    let dir = tempfile::tempdir().unwrap();
    publish(dir.path());
    edit_manifest(dir.path(), |m| {
        m.filter.get_mut("sha256-good").unwrap().file = "x\u{1b}[31m\nforged".to_owned();
    });
    let shown = Lookup::open(dir.path(), SCHEME).unwrap_err().to_string();
    assert!(!shown.contains(char::is_control), "{shown:?}");

    for text in [
        // Escaped, so decoded into the error's message.
        "schema = 2\n\"\\u001b[31m\\r\\nforged\" = 1\n",
        // Raw, so quoted from the input.
        "schema = 2\nx = \u{1b}[31m\r\n",
    ] {
        std::fs::write(dir.path().join(MANIFEST_FILE), text).unwrap();
        let shown = Lookup::open(dir.path(), SCHEME).unwrap_err().to_string();
        assert!(
            !shown.contains(|c: char| c.is_control() && c != '\n'),
            "{shown:?}"
        );
        assert!(
            shown.lines().skip(1).all(|line| line.starts_with("  ")),
            "{shown:?}"
        );
    }
}
