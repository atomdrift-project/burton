//! The on-disk filter: a header page followed by page-sized blocks, every
//! key's probes in one block.
//!
//! The layout, probe derivation, and load checks are specified in
//! `FORMAT.md` at the crate root; this module implements it. Reading is
//! strict: anything the format does not allow is rejected, never interpreted.

use std::fmt;
use std::fs::{File, Metadata};
use std::io;
use std::path::Path;

use sha2::{Digest, Sha256};

/// The one layout version this build reads and writes. Anything else is
/// [`LoadError::UnsupportedVersion`].
///
/// Bump it on any change to the header, the tiers, or how bits are derived,
/// and on any change to the bundle around the filters: an older build then
/// refuses the new files instead of misreading them, and publishers can
/// serve each version from its own prefix. Never reuse a number: pre-release
/// builds read and published formats 1 and 2.
pub const FORMAT_VERSION: u16 = 3;

const MAGIC: [u8; 4] = *b"ADBL";

/// Fixed header length in bytes.
const HEADER_LEN: usize = 36;

/// Bytes in a block: one page. Every probe for a key lands in one block, so
/// a decision reads one page of each filter.
const BLOCK_BYTES: usize = 4096;

/// Bits in a block.
const BLOCK_BITS: u64 = BLOCK_BYTES as u64 * 8;

/// Where the bit array starts. The header is padded with zeros to a whole
/// block, so every block is page-aligned in the file and a read of one never
/// touches two pages.
const DATA_OFFSET: usize = BLOCK_BYTES;

/// Upper bound on hash functions per key. Bounds the probe loop and keeps a
/// corrupt header from producing an absurd amount of work.
const MAX_K: u32 = 64;

/// Highest percentage of set bits a filter may carry. [`Builder::new`] picks k
/// for its m, so a real filter sits near half full. An arbitrary key passes
/// with probability `fill^k`, so a forged all-ones array would bless
/// everything.
const MAX_FILL_PERCENT: u64 = 75;

/// Highest effective false-positive rate a loaded filter may have: `fill^k`,
/// the chance an arbitrary key passes every probe. The header's `k` is as
/// forgeable as the bits, so the fill ceiling alone is not enough: `k = 1` at
/// 74% fill would bless 74% of all keys.
const MAX_EFFECTIVE_FP: f64 = 0.05;

/// Loosest target false-positive rate [`Builder::new`] honours. It sits 50x
/// under [`MAX_EFFECTIVE_FP`], so no real build can reach the load bound.
/// A tiny filter (one block, a handful of keys) cannot set enough bits even
/// with zero collisions, and a large one concentrates near half full.
pub(crate) const MAX_TARGET_FP: f64 = 1e-3;

/// Target used when the caller's is not a positive number.
const FALLBACK_FP: f64 = 1e-9;

/// The category of key a filter holds. Stored in the header so a filter in the
/// wrong slot is rejected rather than consulted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// Canonical package URLs, e.g. `pkg:npm/left-pad@1.3.0`. The canonical
    /// form is the producer's to define; see [`crate::Lookup::open`].
    Purl,
    /// 32-byte SHA-256 artifact digests, used directly with no rehash.
    Sha256,
}

impl Kind {
    /// Every kind, in slot order.
    pub const ALL: [Self; 2] = [Self::Purl, Self::Sha256];

    /// Wire value. Permanent: it is the header's `kind` byte.
    const fn to_u8(self) -> u8 {
        match self {
            Self::Purl => 1,
            Self::Sha256 => 3,
        }
    }

    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Purl),
            // 2 was `url`, never published. The value stays retired.
            3 => Some(Self::Sha256),
            _ => None,
        }
    }

    /// Dense index, for slot arrays: declaration order.
    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    /// Lowercase slug used in artifact file names.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Purl => "purl",
            Self::Sha256 => "sha256",
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The trust tier a filter encodes.
///
/// `Bad` and the `Sighted` tiers differ by provenance, not strength: bad means
/// the producer measured it hostile, sighted means somebody else says so.
/// Keeping them apart lets a consumer report "cited by threat intelligence"
/// without claiming to have found anything itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Tier {
    /// Affirmatively blessed. A hit here, and nowhere else, permits a skip.
    Good,
    /// Catalogued bad by the producer's own analysis.
    Bad,
    /// Corroborated outside claims: two or more independent operators, or one
    /// whose report a person adjudicated.
    SightedHostile,
    /// A lone, unadjudicated outside claim. A flag, not a verdict — but still
    /// enough to deny a skip.
    SightedSuspicious,
}

impl Tier {
    /// Every tier, in slot order.
    pub const ALL: [Self; 4] = [
        Self::Good,
        Self::Bad,
        Self::SightedHostile,
        Self::SightedSuspicious,
    ];

    /// Wire value. Permanent: it is the header's `tier` byte, and a build that
    /// reassigned one would load an old filter into the wrong slot. Append only.
    const fn to_u8(self) -> u8 {
        match self {
            Self::Good => 1,
            Self::Bad => 2,
            // 3 was `unknown-clean`, never published. The value stays retired.
            Self::SightedHostile => 4,
            Self::SightedSuspicious => 5,
        }
    }

    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Good),
            2 => Some(Self::Bad),
            4 => Some(Self::SightedHostile),
            5 => Some(Self::SightedSuspicious),
            _ => None,
        }
    }

    /// Dense index, for slot arrays: declaration order. `Good` is first, so the
    /// adverse tiers are the rest of any slot row.
    pub(crate) const fn index(self) -> usize {
        self as usize
    }

    /// Lowercase slug used in artifact file names.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Good => "good",
            Self::Bad => "bad",
            Self::SightedHostile => "sighted-hostile",
            Self::SightedSuspicious => "sighted-suspicious",
        }
    }
}

/// Canonical artifact stem for a slot, `{kind}-{tier}`, e.g. `purl-good`. The
/// one place file names are spelled; spelled out so that naming a slot never
/// allocates. `stems_spell_kind_dash_tier` holds it to the rule.
pub(crate) const fn stem(kind: Kind, tier: Tier) -> &'static str {
    const STEMS: [[&str; Tier::ALL.len()]; Kind::ALL.len()] = [
        [
            "purl-good",
            "purl-bad",
            "purl-sighted-hostile",
            "purl-sighted-suspicious",
        ],
        [
            "sha256-good",
            "sha256-bad",
            "sha256-sighted-hostile",
            "sha256-sighted-suspicious",
        ],
    ];
    STEMS[kind.index()][tier.index()]
}

impl fmt::Display for Tier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Why a serialized filter could not be loaded. Every variant means the same:
/// the file is unusable, and [`crate::Lookup::open`] refuses the whole bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// Shorter than a complete header, or than the bit array it declares.
    Truncated,
    /// Leading bytes are not `"ADBL"`.
    BadMagic,
    /// A layout version other than [`FORMAT_VERSION`].
    UnsupportedVersion(u16),
    /// A header field holds a value the format does not allow.
    Corrupt(HeaderField),
    /// More bits are set than a correctly sized filter could hold: `set` of
    /// `bits`. Such a filter is forged or corrupt, and would bless almost
    /// any key.
    Overfull {
        /// Bits set in the array.
        set: u64,
        /// Bits in the array.
        bits: u64,
    },
    /// The effective false-positive rate, `(set / bits)^k`, is far above
    /// anything a real build produces: the filter would bless a large share
    /// of arbitrary keys.
    ImplausibleFalsePositiveRate {
        /// Bits set in the array.
        set: u64,
        /// Bits in the array.
        bits: u64,
        /// Hash functions per key, from the header.
        k: u32,
    },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated"),
            Self::BadMagic => f.write_str("bad magic (not an ADBL filter)"),
            Self::UnsupportedVersion(v) => {
                write!(f, "format v{v}, this build reads v{FORMAT_VERSION}")
            }
            Self::Corrupt(field) => write!(f, "corrupt header: {field}"),
            Self::Overfull { set, bits } => write!(
                f,
                "implausibly full bit array: {set} of {bits} bits set (max {MAX_FILL_PERCENT}%)"
            ),
            Self::ImplausibleFalsePositiveRate { set, bits, k } => write!(
                f,
                "implausible false-positive rate {:.4}: {set} of {bits} bits set, k={k} (max {MAX_EFFECTIVE_FP})",
                effective_fp(*set, *bits, *k)
            ),
        }
    }
}

impl std::error::Error for LoadError {}

/// The header field a [`LoadError::Corrupt`] filter got wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HeaderField {
    /// The key kind is not one the format defines.
    Kind,
    /// The trust tier is not one the format defines.
    Tier,
    /// `k`, the probes per key, is out of range.
    K,
    /// `m`, the bits in the array, is not a whole number of blocks.
    M,
    /// The reserved field, or the padding after the header, is not zero.
    Reserved,
}

impl fmt::Display for HeaderField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Kind => f.write_str("unknown key kind"),
            Self::Tier => f.write_str("unknown trust tier"),
            Self::K => write!(f, "k outside 1..={MAX_K}"),
            Self::M => write!(f, "m not a positive multiple of {BLOCK_BITS}"),
            Self::Reserved => f.write_str("reserved bytes are nonzero"),
        }
    }
}

/// A parsed header: everything about a filter but its bits. The version is
/// not kept: [`Header::parse`] accepts only [`FORMAT_VERSION`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) kind: Kind,
    pub(crate) tier: Tier,
    k: u32,
    /// Blocks in the bit array; `m` is this many [`BLOCK_BITS`].
    blocks: u64,
    pub(crate) n: u64,
}

impl Header {
    /// Parse a header, rejecting any field that is structurally invalid. Says
    /// nothing about the bits that follow.
    fn parse(head: &[u8; HEADER_LEN]) -> Result<Self, LoadError> {
        if head[..4] != MAGIC {
            return Err(LoadError::BadMagic);
        }
        let version = u16::from_le_bytes(bytes_at(head, 4));
        if version != FORMAT_VERSION {
            return Err(LoadError::UnsupportedVersion(version));
        }
        let kind = Kind::from_u8(head[6]).ok_or(LoadError::Corrupt(HeaderField::Kind))?;
        let tier = Tier::from_u8(head[7]).ok_or(LoadError::Corrupt(HeaderField::Tier))?;
        let k = u32::from_le_bytes(bytes_at(head, 8));
        if k == 0 || k > MAX_K {
            return Err(LoadError::Corrupt(HeaderField::K));
        }
        let m_bits = u64::from_le_bytes(bytes_at(head, 12));
        if m_bits == 0 || m_bits % BLOCK_BITS != 0 {
            return Err(LoadError::Corrupt(HeaderField::M));
        }
        if u64::from_le_bytes(bytes_at(head, 28)) != 0 {
            return Err(LoadError::Corrupt(HeaderField::Reserved));
        }
        Ok(Self {
            kind,
            tier,
            k,
            blocks: m_bits / BLOCK_BITS,
            n: u64::from_le_bytes(bytes_at(head, 20)),
        })
    }

    /// Bits in the array, `m`.
    const fn m_bits(&self) -> u64 {
        self.blocks * BLOCK_BITS
    }

    /// Bytes in the whole image: the padded header, then the blocks.
    const fn image_len(&self) -> u64 {
        DATA_OFFSET as u64 + self.blocks * BLOCK_BYTES as u64
    }

    /// The block every probe for `digest` falls in, and the probes within it.
    /// One derivation shared by insert and query, so they cannot drift.
    fn locate(&self, digest: &[u8; 32]) -> (u64, Probes) {
        let lane = |i: usize| u64::from_le_bytes(bytes_at(digest, 8 * i));
        // The block comes from the last lane, by multiply-shift: that maps it
        // evenly onto any block count, where a modulus would favour low
        // blocks and a mask would need a power of two.
        let block = ((u128::from(lane(3)) * u128::from(self.blocks)) >> 64) as u64;
        // The probes come from the other three, so keys that differ anywhere
        // in them, patterned test digests included, share no probe set.
        let seed = lane(0) ^ lane(1).rotate_left(21) ^ lane(2).rotate_left(42);
        let probes = Probes {
            state: seed,
            word: 0,
            in_word: 0,
            left: self.k,
        };
        (block, probes)
    }
}

/// An immutable filter, as built or as loaded from its on-disk image.
///
/// One buffer holds the whole file image: loading does not copy the bit array
/// out of it and writing hands it straight back, so a 32 MiB filter costs
/// 32 MiB once. Membership testing is deliberately not public.
pub struct Filter {
    /// The whole on-disk image: the header padded to [`DATA_OFFSET`], then
    /// the blocks.
    bytes: Vec<u8>,
    header: Header,
}

impl fmt::Debug for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Filter")
            .field("stem", &self.stem())
            .field("k", &self.header.k)
            .field("blocks", &self.header.blocks)
            .field("n", &self.header.n)
            .finish_non_exhaustive()
    }
}

impl Filter {
    /// The key category this filter holds.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.header.kind
    }

    /// The trust tier this filter encodes.
    #[must_use]
    pub const fn tier(&self) -> Tier {
        self.header.tier
    }

    /// Keys inserted at build time.
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.header.n
    }

    /// True when no keys were inserted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.header.n == 0
    }

    /// Canonical artifact stem, e.g. `purl-good`.
    #[must_use]
    pub const fn stem(&self) -> &'static str {
        stem(self.header.kind, self.header.tier)
    }

    /// The on-disk image, ready to write. No allocation, no copy.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Test a key for possible membership. `false` is authoritative; `true` is
    /// probabilistic.
    ///
    /// Crate-private, and staying that way: anyone who can ask one filter this
    /// can act on a `good` hit without consulting the adverse tiers.
    pub(crate) fn may_contain(&self, digest: &[u8; 32]) -> bool {
        let (block, probes) = self.header.locate(digest);
        let start = block_start(block);
        all_set(&self.bytes[start..start + BLOCK_BYTES], probes)
    }

    /// Parse a filter from its on-disk image, taking ownership of the buffer.
    ///
    /// This is the full check, bits included, and what an installer should run
    /// on every downloaded file. [`crate::Lookup::open`] reads only headers.
    ///
    /// # Errors
    /// [`LoadError`] if the buffer is truncated, the magic or version does not
    /// match, a header field or the padding is invalid, or the bit array is
    /// implausibly full.
    pub fn load(bytes: Vec<u8>) -> Result<Self, LoadError> {
        let header = Header::parse(bytes.first_chunk().ok_or(LoadError::Truncated)?)?;
        let (k, m_bits) = (header.k, header.m_bits());
        // The image is the padded header plus exactly its blocks, no more.
        if bytes.len() as u64 != header.image_len() {
            return Err(LoadError::Truncated);
        }
        // The padding is reserved, as the reserved field is.
        if bytes[HEADER_LEN..DATA_OFFSET].iter().any(|&b| b != 0) {
            return Err(LoadError::Corrupt(HeaderField::Reserved));
        }
        // The array is whole blocks, so a whole number of words: count by word.
        let set: u64 = bytes[DATA_OFFSET..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|w| u64::from(u64::from_ne_bytes(*w).count_ones()))
            .sum();
        if u128::from(set) * 100 > u128::from(m_bits) * u128::from(MAX_FILL_PERCENT) {
            return Err(LoadError::Overfull { set, bits: m_bits });
        }
        if effective_fp(set, m_bits, k) > MAX_EFFECTIVE_FP {
            return Err(LoadError::ImplausibleFalsePositiveRate {
                set,
                bits: m_bits,
                k,
            });
        }
        Ok(Self { bytes, header })
    }
}

/// A filter file read as probes need it, never loaded whole.
///
/// Opening checks the header and that the file is exactly as long as the
/// header declares; the bits are not read, so their fill is not checked here.
/// That is [`Filter::load`]'s job, for whoever installs a bundle. Reads are
/// positional, so one handle serves any number of threads at once.
#[derive(Debug)]
pub(crate) struct OnDisk {
    file: File,
    header: Header,
}

/// Why a filter file could not be opened for probing.
#[derive(Debug)]
pub(crate) enum OnDiskError {
    /// The file could not be read.
    Io(io::Error),
    /// The file is not a valid filter.
    Invalid(LoadError),
}

impl OnDisk {
    pub(crate) fn open(path: &Path) -> Result<Self, OnDiskError> {
        let (file, meta) = open_regular(path).map_err(OnDiskError::Io)?;
        let mut head = [0u8; HEADER_LEN];
        match read_at(&file, &mut head, 0) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                return Err(OnDiskError::Invalid(LoadError::Truncated));
            }
            Err(e) => return Err(OnDiskError::Io(e)),
        }
        let header = Header::parse(&head).map_err(OnDiskError::Invalid)?;
        if meta.len() != header.image_len() {
            return Err(OnDiskError::Invalid(LoadError::Truncated));
        }
        Ok(Self { file, header })
    }

    pub(crate) const fn header(&self) -> &Header {
        &self.header
    }

    /// [`Filter::may_contain`], reading the one page-aligned block the key's
    /// probes fall in. The offset stays `u64`: a file may be larger than the
    /// address space.
    pub(crate) fn may_contain(&self, digest: &[u8; 32]) -> io::Result<bool> {
        let (block, probes) = self.header.locate(digest);
        let mut bits = [0u8; BLOCK_BYTES];
        read_at(
            &self.file,
            &mut bits,
            DATA_OFFSET as u64 + block * BLOCK_BYTES as u64,
        )?;
        Ok(all_set(&bits, probes))
    }
}

/// Open a regular file for reading, with the metadata of the very file opened.
/// Anything else is refused: a device or directory has no fixed contents.
///
/// On Unix the path is also checked first, because merely opening a FIFO blocks
/// until something writes to it, and opening a device can have side effects.
pub(crate) fn open_regular(path: &Path) -> io::Result<(File, Metadata)> {
    let irregular = || io::Error::other("not a regular file");
    if cfg!(unix) && !std::fs::metadata(path)?.is_file() {
        return Err(irregular());
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(irregular());
    }
    Ok((file, meta))
}

/// Fill `buf` from `offset`, without moving a cursor another thread may share.
#[cfg(unix)]
fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buf, offset)
}

/// Fill `buf` from `offset`. Elsewhere a handle is never shared, so the cursor
/// is ours to move.
#[cfg(not(unix))]
fn read_at(mut file: &File, buf: &mut [u8], offset: u64) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

/// Accumulates keys and produces a [`Filter`]. Bloom filters cannot delete, so
/// revoking a key means rebuilding without it.
#[derive(Debug)]
pub(crate) struct Builder {
    bytes: Vec<u8>,
    header: Header,
}

impl Builder {
    /// Size a builder for `expected` keys at `target_fp` false-positive rate.
    ///
    /// `target_fp` above [`MAX_TARGET_FP`] is clamped to it, since a looser
    /// filter would be refused at load; one that is not a positive number
    /// builds at `1e-9`. `expected` is floored at 1 so the filter is never
    /// empty of blocks.
    ///
    /// `k = ⌈log2(1/p)⌉` and `m = -n·ln(p) / (ln 2)²`, the textbook pair, then
    /// `k/1000` more bits: blocking leaves some blocks above the mean load,
    /// which those bits buy back for every `k` up to 64. `m` is rounded up
    /// to whole blocks, and to no more than that.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "inputs are small positive counts and probabilities, and k is \
                  clamped; the block count of a filter that fits in memory \
                  fits in usize"
    )]
    pub(crate) fn new(kind: Kind, tier: Tier, expected: u64, target_fp: f64) -> Self {
        const LN2: f64 = std::f64::consts::LN_2;
        let n = expected.max(1);
        // NaN fails the comparison, so it falls back too.
        let p = if target_fp > 0.0 {
            target_fp.min(MAX_TARGET_FP)
        } else {
            FALLBACK_FP
        };
        let k = ((-p.log2()).ceil() as u32).clamp(1, MAX_K);
        let bits = -(n as f64) * p.ln() / (LN2 * LN2) * (1.0 + f64::from(k) / 1000.0);
        let blocks = ((bits / BLOCK_BITS as f64).ceil() as u64).max(1);

        let mut bytes = vec![0u8; DATA_OFFSET + blocks as usize * BLOCK_BYTES];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4..6].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes[6] = kind.to_u8();
        bytes[7] = tier.to_u8();
        bytes[8..12].copy_from_slice(&k.to_le_bytes());
        bytes[12..20].copy_from_slice(&(blocks * BLOCK_BITS).to_le_bytes());
        // n is patched in by build(); the reserved field and padding stay zero.

        Self {
            bytes,
            header: Header {
                kind,
                tier,
                k,
                blocks,
                n: 0,
            },
        }
    }

    /// Insert a 32-byte SHA-256 digest: a [`Kind::Sha256`] key itself, or the
    /// [`digest_of`] a variable-length key.
    pub(crate) fn insert_digest(&mut self, digest: &[u8; 32]) {
        let (block, probes) = self.header.locate(digest);
        let start = block_start(block);
        let bits = &mut self.bytes[start..start + BLOCK_BYTES];
        for bit in probes {
            bits[bit / 8] |= 1 << (bit % 8);
        }
        self.header.n += 1;
    }

    /// Finalize into an immutable [`Filter`].
    #[must_use]
    pub(crate) fn build(mut self) -> Filter {
        self.bytes[20..28].copy_from_slice(&self.header.n.to_le_bytes());
        Filter {
            bytes: self.bytes,
            header: self.header,
        }
    }
}

/// Where block `block` starts in an in-memory image. [`OnDisk`] has no such
/// bound and never narrows.
#[expect(
    clippy::cast_possible_truncation,
    reason = "block is below the header's block count, and an image in memory \
              holds every block, so its offset fits in usize"
)]
const fn block_start(block: u64) -> usize {
    DATA_OFFSET + block as usize * BLOCK_BYTES
}

/// Whether every probe's bit is set in `block`, one block of a bit array.
/// `all` short-circuits, so a miss costs about two probes rather than k.
fn all_set(block: &[u8], mut probes: Probes) -> bool {
    probes.all(|bit| block[bit / 8] & (1 << (bit % 8)) != 0)
}

/// The `k` bit indices for one key within its block, drawn from `SplitMix64`:
/// each output yields four, from its 16-bit quarters, low quarter first, each
/// taken mod [`BLOCK_BITS`]. An iterator, so a query stops at the first clear
/// bit.
///
/// Not double hashing: within a block that leaves a key's whole probe set
/// fixed by about 29 bits, and keys sharing a step overlap so much that the
/// false-positive rate cannot fall below about 1e-5, whatever the size.
struct Probes {
    state: u64,
    word: u64,
    in_word: u32,
    left: u32,
}

impl Iterator for Probes {
    type Item = usize;

    #[inline]
    fn next(&mut self) -> Option<usize> {
        self.left = self.left.checked_sub(1)?;
        if self.in_word == 0 {
            self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            self.word = splitmix64(self.state);
            self.in_word = 4;
        }
        self.in_word -= 1;
        // Below BLOCK_BITS, so it fits any usize.
        let bit = (self.word % BLOCK_BITS) as usize;
        self.word >>= 16;
        Some(bit)
    }
}

/// `SplitMix64`'s output function (Steele, Lea, and Flood, 2014).
const fn splitmix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The `N` bytes of `bytes` starting at the constant offset `at`.
fn bytes_at<const N: usize, const L: usize>(bytes: &[u8; L], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

/// The chance an arbitrary key passes all `k` probes of an array with `set` of
/// `bits` bits set: `(set / bits)^k`.
#[expect(
    clippy::cast_precision_loss,
    reason = "bit counts are far below 2^53, where u64 to f64 is exact"
)]
fn effective_fp(set: u64, bits: u64, k: u32) -> f64 {
    (set as f64 / bits as f64).powi(i32::try_from(k).unwrap_or(i32::MAX))
}

/// SHA-256 of a variable-length key.
pub(crate) fn digest_of(key: &[u8]) -> [u8; 32] {
    Sha256::digest(key).into()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn build(keys: &[&str], fp: f64) -> Filter {
        let mut b = Builder::new(Kind::Purl, Tier::Good, keys.len() as u64, fp);
        for k in keys {
            b.insert_digest(&digest_of(k.as_bytes()));
        }
        b.build()
    }

    #[test]
    fn never_misses_a_key_it_holds() {
        let keys: Vec<String> = (0..5_000).map(|i| format!("pkg:npm/p{i}@1.0.0")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let f = build(&refs, 1e-9);
        for k in &refs {
            assert!(f.may_contain(&digest_of(k.as_bytes())), "lost {k}");
        }
    }

    #[test]
    fn false_positive_rate_meets_the_target() {
        let keys: Vec<String> = (0..20_000).map(|i| format!("in{i}")).collect();
        let refs: Vec<&str> = keys.iter().map(String::as_str).collect();
        let f = build(&refs, 1e-3);
        let fp = (0..50_000)
            .filter(|i| f.may_contain(&digest_of(format!("out{i}").as_bytes())))
            .count();
        // Budget is 50 at p=1e-3; a wide margin keeps this from flaking.
        assert!(fp < 150, "{fp} false positives in 50000");
    }

    #[test]
    fn k_is_sized_for_the_target_not_for_the_block() {
        // 1e-9 needs 30 probes. The textbook k for a one-key filter rounded up
        // to a whole block would be far larger and buy accuracy nobody asked for.
        let f = build(&["a"], 1e-9);
        assert_eq!(f.header.k, 30);
    }

    /// Uniform test digests without hashing: `SplitMix64` over a counter.
    fn random_digests(seed: u64, n: usize) -> Vec<[u8; 32]> {
        (0..n as u64)
            .map(|i| {
                let mut d = [0u8; 32];
                for (j, lane) in d.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                    let z =
                        splitmix64(seed ^ (i * 4 + j as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
                    lane.copy_from_slice(&z.to_le_bytes());
                }
                d
            })
            .collect()
    }

    fn filled(n: usize, p: f64) -> Filter {
        let mut b = Builder::new(Kind::Sha256, Tier::Good, n as u64, p);
        for d in random_digests(1, n) {
            b.insert_digest(&d);
        }
        b.build()
    }

    fn false_positives(f: &Filter, trials: usize) -> usize {
        random_digests(2, trials)
            .iter()
            .filter(|d| f.may_contain(d))
            .count()
    }

    /// Probes must be independent within a block. Double hashing there fixes a
    /// key's probe set by about 29 bits, and keys sharing a step overlap so
    /// much that a 1e-6 filter answers wrongly about 1 in 50,000: some 40
    /// false positives here, where the target allows about 2.
    #[test]
    fn there_is_no_false_positive_floor() {
        let f = filled(5_000, 1e-6);
        let hits = false_positives(&f, 2_000_000);
        assert!(hits <= 10, "{hits} false positives in 2,000,000 at 1e-6");
    }

    /// Many blocks, each loaded unevenly, still meet the target: the k/1000
    /// margin pays for blocking.
    #[test]
    fn blocking_meets_the_target_at_scale() {
        let f = filled(100_000, 1e-3);
        assert!(f.header.blocks > 40, "{} blocks", f.header.blocks);
        let trials = 1_000_000;
        let hits = false_positives(&f, trials);
        // About 800 expected; 1,200 is ten standard deviations above 1e-3's 1,000.
        assert!(hits <= 1_200, "{hits} false positives in {trials} at 1e-3");
    }

    /// Size follows the keys, to the block: never doubled to a power of two.
    #[test]
    #[allow(clippy::cast_precision_loss)]
    fn a_filter_is_as_large_as_its_keys_need() {
        for (n, p) in [(200_000u64, 1e-9), (1_000_000, 1e-3), (300_000, 1e-12)] {
            let f = Builder::new(Kind::Sha256, Tier::Good, n, p).build();
            let k = f.header.k;
            let ideal = -(n as f64) * p.ln() / (std::f64::consts::LN_2.powi(2));
            let bits = f.header.m_bits() as f64;
            let margin = 1.0 + f64::from(k) / 1000.0;
            assert!(
                bits >= ideal * margin && bits < ideal * margin + BLOCK_BITS as f64,
                "n={n} p={p}: {bits} bits for an ideal of {ideal}"
            );
        }
    }

    /// Inserting a key touches one block and no other.
    #[test]
    fn a_key_sets_bits_in_one_block_only() {
        for d in random_digests(3, 50) {
            let mut b = Builder::new(Kind::Sha256, Tier::Good, 10_000, 1e-9);
            b.insert_digest(&d);
            let f = b.build();
            let touched = f.as_bytes()[DATA_OFFSET..]
                .as_chunks::<BLOCK_BYTES>()
                .0
                .iter()
                .filter(|block| block.iter().any(|&byte| byte != 0))
                .count();
            assert_eq!(touched, 1);
            assert!(f.may_contain(&d));
        }
    }

    /// The block is chosen evenly over any count, not only powers of two.
    #[test]
    fn keys_spread_evenly_over_any_block_count() {
        let header = Header {
            kind: Kind::Sha256,
            tier: Tier::Good,
            k: 1,
            blocks: 3,
            n: 0,
        };
        let mut counts = [0u32; 3];
        for d in random_digests(4, 30_000) {
            let (block, _) = header.locate(&d);
            counts[usize::try_from(block).unwrap()] += 1;
        }
        for c in counts {
            assert!((9_500..=10_500).contains(&c), "{counts:?}");
        }
    }

    /// The wire vector Pulsar's Go builder and Scan's tests share, computed
    /// from FORMAT.md by a separate implementation: one key, lanes 5, 2, 0,
    /// 0, at 1e-3 (k = 10, one block).
    #[test]
    fn matches_the_shared_wire_vector() {
        let mut digest = [0u8; 32];
        digest[0] = 5;
        digest[8] = 2;
        let mut b = Builder::new(Kind::Sha256, Tier::Good, 1, 1e-3);
        b.insert_digest(&digest);
        let f = b.build();
        let image = f.as_bytes();
        assert_eq!(image.len(), 2 * BLOCK_BYTES);
        assert_eq!(
            image[..20],
            [
                b'A', b'D', b'B', b'L', 3, 0, 3, 1, 10, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0
            ]
        );
        let set: Vec<(usize, u8)> = image[DATA_OFFSET..]
            .iter()
            .enumerate()
            .filter(|&(_, &byte)| byte != 0)
            .map(|(i, &byte)| (i, byte))
            .collect();
        assert_eq!(
            set,
            [
                (280, 4),
                (2153, 8),
                (2317, 32),
                (2432, 1),
                (3018, 4),
                (3290, 64),
                (3741, 32),
                (3755, 1),
                (3942, 4),
                (4057, 128)
            ]
        );
        digest[0] = 6;
        assert!(!f.may_contain(&digest));
    }

    #[test]
    fn padding_after_the_header_must_be_zero() {
        let mut bytes = build(&["x"], 1e-9).as_bytes().to_vec();
        bytes[DATA_OFFSET - 1] = 1;
        assert_eq!(
            Filter::load(bytes).err(),
            Some(LoadError::Corrupt(HeaderField::Reserved))
        );
    }

    #[test]
    fn a_nonpositive_target_falls_back_to_a_safe_default() {
        for fp in [0.0, -1.0, f64::NAN, f64::NEG_INFINITY] {
            assert_eq!(
                build(&["a"], fp).header.k,
                30,
                "fp={fp} should fall back to 1e-9"
            );
        }
    }

    /// A target too loose for `load` to accept is clamped to the loosest one
    /// it would, not replaced by a far tighter one.
    #[test]
    fn a_target_past_the_cap_is_clamped() {
        for fp in [
            MAX_TARGET_FP,
            MAX_TARGET_FP * 1.01,
            1e-2,
            0.5,
            1.0,
            f64::INFINITY,
        ] {
            assert_eq!(
                build(&["a"], fp).header.k,
                10,
                "fp={fp} should clamp to 1e-3"
            );
        }
    }

    #[test]
    fn debug_never_prints_the_bit_array() {
        let shown = format!("{:?}", build(&["a"], 1e-9));
        assert!(shown.contains("purl-good"), "{shown}");
        assert!(!shown.contains("bytes"), "{shown}");
    }

    #[test]
    fn round_trips_through_bytes() {
        let f = build(&["pkg:npm/left-pad@1.3.0"], 1e-9);
        let back = Filter::load(f.as_bytes().to_vec()).unwrap();
        assert_eq!(back.kind(), Kind::Purl);
        assert_eq!(back.tier(), Tier::Good);
        assert_eq!(back.len(), 1);
        assert_eq!(back.stem(), "purl-good");
        assert!(back.may_contain(&digest_of(b"pkg:npm/left-pad@1.3.0")));
    }

    #[test]
    fn rejects_what_it_does_not_understand() {
        let good = build(&["x"], 1e-9).as_bytes().to_vec();
        let with = |at: usize, patch: &[u8]| {
            let mut bytes = good.clone();
            bytes[at..at + patch.len()].copy_from_slice(patch);
            Filter::load(bytes).err()
        };

        assert_eq!(Filter::load(vec![0; 4]).err(), Some(LoadError::Truncated));
        assert_eq!(with(0, b"XXXX"), Some(LoadError::BadMagic));
        for version in [0u16, 1, 2, 4, 99] {
            assert_eq!(
                with(4, &version.to_le_bytes()),
                Some(LoadError::UnsupportedVersion(version))
            );
        }
        // 2 is the withdrawn `url` kind, 3 the withdrawn `unknown-clean` tier.
        assert_eq!(with(6, &[2]), Some(LoadError::Corrupt(HeaderField::Kind)));
        assert_eq!(with(7, &[3]), Some(LoadError::Corrupt(HeaderField::Tier)));
        assert_eq!(
            with(8, &0u32.to_le_bytes()),
            Some(LoadError::Corrupt(HeaderField::K))
        );
        for m in [0u64, 8, 63, 100] {
            assert_eq!(
                with(12, &m.to_le_bytes()),
                Some(LoadError::Corrupt(HeaderField::M)),
                "m={m}"
            );
        }
        assert_eq!(
            with(8, &(MAX_K + 1).to_le_bytes()),
            Some(LoadError::Corrupt(HeaderField::K))
        );
        assert_eq!(
            with(28, &1u64.to_le_bytes()),
            Some(LoadError::Corrupt(HeaderField::Reserved))
        );

        let mut short = good;
        short.truncate(HEADER_LEN + 1);
        assert_eq!(Filter::load(short).err(), Some(LoadError::Truncated));
    }

    /// `ALL` is hand-written but the slot arrays are sized by it. A variant
    /// added to the enum and not to `ALL` would get a filter nobody consults.
    #[test]
    fn all_lists_every_variant() {
        let tiers = (0u8..=255).filter_map(Tier::from_u8).count();
        assert_eq!(Tier::ALL.len(), tiers, "Tier::ALL is missing a variant");
        let kinds = (0u8..=255).filter_map(Kind::from_u8).count();
        assert_eq!(Kind::ALL.len(), kinds, "Kind::ALL is missing a variant");
    }

    #[test]
    fn wire_values_round_trip_and_are_distinct() {
        for t in Tier::ALL {
            assert_eq!(Tier::from_u8(t.to_u8()), Some(t), "{t:?}");
        }
        for k in Kind::ALL {
            assert_eq!(Kind::from_u8(k.to_u8()), Some(k), "{k:?}");
        }
        let indices: Vec<usize> = Tier::ALL.iter().map(|t| t.index()).collect();
        assert_eq!(indices, (0..Tier::ALL.len()).collect::<Vec<_>>());
        let indices: Vec<usize> = Kind::ALL.iter().map(|k| k.index()).collect();
        assert_eq!(indices, (0..Kind::ALL.len()).collect::<Vec<_>>());
    }

    #[test]
    fn stems_spell_kind_dash_tier() {
        for kind in Kind::ALL {
            for tier in Tier::ALL {
                assert_eq!(stem(kind, tier), format!("{kind}-{tier}"));
            }
        }
    }

    #[test]
    fn stems_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for kind in Kind::ALL {
            for tier in Tier::ALL {
                let stem = stem(kind, tier);
                assert!(seen.insert(stem), "duplicate stem {stem}");
            }
        }
    }

    #[test]
    fn an_empty_filter_holds_nothing() {
        let f = Builder::new(Kind::Sha256, Tier::Good, 0, 1e-9).build();
        assert!(f.is_empty());
        assert_eq!(f.len(), 0);
        for tag in 0..64u8 {
            assert!(!f.may_contain(&[tag; 32]));
        }
    }

    /// The sizing rule has to hold across the range, not just at one point.
    #[test]
    fn sizing_meets_the_target_across_the_range() {
        for (n, p) in [(100u64, 1e-2), (1_000, 1e-3), (10_000, 1e-4), (5_000, 1e-6)] {
            let mut b = Builder::new(Kind::Sha256, Tier::Good, n, p);
            for i in 0..n {
                b.insert_digest(&digest_of(format!("in-{n}-{i}").as_bytes()));
            }
            let f = b.build();

            let trials = 200_000u32;
            let hits = (0..trials)
                .filter(|i| f.may_contain(&digest_of(format!("out-{n}-{i}").as_bytes())))
                .count();
            let observed = f64::from(u32::try_from(hits).unwrap()) / f64::from(trials);
            // Generous headroom: this is a sanity bound, not a distribution test.
            assert!(observed <= p * 10.0, "n={n} p={p}: observed {observed}");
        }
    }

    /// A parser fed damaged bytes must return an error, never panic. Every byte
    /// of a valid filter is flipped in turn, plus every truncation.
    #[test]
    fn load_never_panics_on_damaged_input() {
        let good = build(&["a", "b", "c"], 1e-3).as_bytes().to_vec();

        for i in 0..good.len() {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut bytes = good.clone();
                bytes[i] ^= mask;
                // Must not panic. Either outcome is acceptable.
                if let Ok(f) = Filter::load(bytes) {
                    let _ = f.may_contain(&[0u8; 32]);
                }
            }
        }
        for len in 0..good.len().min(256) {
            let mut bytes = good.clone();
            bytes.truncate(len);
            assert!(Filter::load(bytes).is_err(), "truncation to {len} loaded");
        }
        for extra in 1..8 {
            let mut bytes = good.clone();
            bytes.resize(good.len() + extra, 0);
            assert!(
                Filter::load(bytes).is_err(),
                "{extra} trailing bytes loaded"
            );
        }
    }

    /// A header may declare an enormous `m` without the bytes to back it.
    #[test]
    fn an_absurd_m_is_rejected_not_allocated() {
        let mut bytes = build(&["x"], 1e-9).as_bytes().to_vec();
        bytes[12..20].copy_from_slice(&(1u64 << 62).to_le_bytes());
        assert_eq!(Filter::load(bytes).err(), Some(LoadError::Truncated));
    }

    /// A forged array with every bit set would bless every key.
    #[test]
    fn an_all_ones_filter_is_rejected() {
        let mut bytes = build(&["x"], 1e-9).as_bytes().to_vec();
        let bits = (bytes.len() - DATA_OFFSET) as u64 * 8;
        bytes[DATA_OFFSET..].fill(0xff);
        assert_eq!(
            Filter::load(bytes).err(),
            Some(LoadError::Overfull { set: bits, bits })
        );
    }

    #[test]
    fn the_fill_ceiling_is_exact() {
        let mut bytes = Builder::new(Kind::Sha256, Tier::Good, 0, 1e-9)
            .build()
            .as_bytes()
            .to_vec();
        let array = &mut bytes[DATA_OFFSET..];
        let at_limit = array.len() * 3 / 4; // 75% of the bytes, all ones
        array[..at_limit].fill(0xff);
        assert!(Filter::load(bytes.clone()).is_ok(), "75% full must load");

        bytes[DATA_OFFSET + at_limit] = 1;
        assert!(matches!(
            Filter::load(bytes).err(),
            Some(LoadError::Overfull { .. })
        ));
    }

    /// The header's `k` is forgeable too: an array under the fill ceiling
    /// still blesses most keys when it claims a single probe.
    #[test]
    fn a_forged_k_of_one_is_rejected() {
        let mut bytes = Builder::new(Kind::Sha256, Tier::Good, 100, 1e-9)
            .build()
            .as_bytes()
            .to_vec();
        let array = &mut bytes[DATA_OFFSET..];
        let filled = array.len() * 74 / 100; // about 74% of bits set
        array[..filled].fill(0xff);
        assert!(
            Filter::load(bytes.clone()).is_ok(),
            "at the real k this fill is harmless"
        );

        bytes[8..12].copy_from_slice(&1u32.to_le_bytes());
        assert!(matches!(
            Filter::load(bytes).err(),
            Some(LoadError::ImplausibleFalsePositiveRate { k: 1, .. })
        ));
    }

    /// Small filters at the loosest accepted target, where the spread of the
    /// fill is widest, must still load.
    #[test]
    fn small_filters_at_the_loosest_target_load() {
        for n in 1..=300u64 {
            let mut b = Builder::new(Kind::Sha256, Tier::Good, n, MAX_TARGET_FP);
            for i in 0..n {
                b.insert_digest(&digest_of(format!("small-{n}-{i}").as_bytes()));
            }
            let loaded = Filter::load(b.build().as_bytes().to_vec());
            assert!(loaded.is_ok(), "n={n}: {loaded:?}");
        }
    }

    /// Real filters, at realistic sizes and every target in use, stay well
    /// clear of the ceiling. 1e-2 is past [`MAX_TARGET_FP`] and is clamped.
    #[test]
    fn real_filters_load() {
        for (n, p) in [
            (1u64, 1e-9),
            (4, 1e-3),
            (5_000, 1e-9),
            (20_000, 1e-3),
            (1_000, 1e-2),
        ] {
            let mut b = Builder::new(Kind::Sha256, Tier::Good, n, p);
            for i in 0..n {
                b.insert_digest(&digest_of(format!("real-{n}-{i}").as_bytes()));
            }
            let loaded = Filter::load(b.build().as_bytes().to_vec());
            assert_eq!(
                loaded.as_ref().map(Filter::len).ok(),
                Some(n),
                "n={n} p={p}: {loaded:?}"
            );
        }
    }
}
