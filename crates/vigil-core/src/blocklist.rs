//! Compact, deterministic, zero-allocation memory-mappable binary blocklist (`lists.blk`).
//!
//! Designed for mobile Network Extensions (iOS `NEPacketTunnelProvider` / `NEFilterDataProvider`
//! `< 20 MB` RAM cap) and desktop daemons (`unsafe_code = "forbid"`).
//!
//! ## Binary Layout (`VBLK0001`, little-endian)
//!
//! - **Header (64 bytes):**
//!   - `[0..8]`   Magic bytes: `VBLK0001`
//!   - `[8..10]`  `category_count: u16` (`<= 64`)
//!   - `[10..12]` `flags_reserved: u16` (`0`)
//!   - `[12..16]` `entry_count: u32`
//!   - `[16..20]` `categories_offset: u32` (`64`)
//!   - `[20..24]` `entries_offset: u32`
//!   - `[24..28]` `strings_offset: u32`
//!   - `[28..32]` `reserved: u32` (`0`)
//!   - `[32..64]` `payload_sha256: [u8; 32]` (`SHA-256` of `&bytes[64..]`, matching
//!     `PolicyBundle.categories.list_bundle_sha256`)
//! - **Categories table (`categories_offset..entries_offset`):**
//!   - `category_count` entries, sorted lexicographically by ASCII lowercase name:
//!     `len: u8`, `utf8_bytes: [u8; len]`. Bit `1u64 << index` identifies the category.
//! - **Sorted reverse-label entry index (`entries_offset..strings_offset`):**
//!   - `entry_count` fixed 14-byte records sorted strictly by `(reverse_domain_bytes, kind)`:
//!     - `[0..4]`  `str_offset: u32` (relative to `strings_offset`)
//!     - `[4]`     `str_len: u8` (`1..=253`)
//!     - `[5]`     `kind: u8` (`0` = exact domain, `1` = wildcard parent `*.domain` + bare `domain`)
//!     - `[6..14]` `category_mask: u64`
//! - **String pool (`strings_offset..len`):**
//!   - Concatenated reverse-label ASCII lowercase domain strings (e.g., `com.example.bad`),
//!     deduplicated across adjacent exact/wildcard entries sharing the same reverse domain.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt::Write as _;

use sha2::{Digest, Sha256};

/// 8-byte file magic for Vigil binary blocklist v1 (`VBLK0001`).
pub const BLOCKLIST_MAGIC: [u8; 8] = *b"VBLK0001";

/// Fixed header length in bytes.
pub const BLOCKLIST_HEADER_LEN: usize = 64;

/// Fixed entry record size in bytes (`str_offset: u32`, `str_len: u8`, `kind: u8`, `category_mask: u64`).
pub const BLOCKLIST_ENTRY_LEN: usize = 14;

/// Maximum distinct categories representable in the 64-bit category bitmask.
pub const MAX_BLOCKLIST_CATEGORIES: usize = 64;

/// Maximum normalized domain length (RFC 1035).
pub const MAX_DOMAIN_LEN: usize = 253;

/// Longest name of a category that [`BlocklistRef::check_names`] accepts.
const MAX_CATEGORY_NAME_LEN: usize = 64;

/// Entry kind: exact domain match only.
pub const ENTRY_KIND_EXACT: u8 = 0;

/// Entry kind: wildcard match covering `domain` and `*.domain`.
pub const ENTRY_KIND_WILDCARD: u8 = 1;

/// Errors returned while building, parsing, or verifying `lists.blk` artifacts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BlocklistError {
    /// Binary buffer is shorter than the fixed header.
    #[error("blocklist truncated: expected at least {BLOCKLIST_HEADER_LEN} bytes, got {0}")]
    Truncated(usize),

    /// Header magic does not match `VBLK0001`.
    #[error("invalid blocklist magic (expected VBLK0001)")]
    InvalidMagic,

    /// Header SHA-256 payload digest does not match actual payload bytes.
    #[error("blocklist payload SHA-256 checksum mismatch")]
    ChecksumMismatch,

    /// Expected bundle digest (from `PolicyBundle.categories.list_bundle_sha256`) does not match.
    #[error("blocklist digest {actual} does not match expected policy digest {expected}")]
    BundleDigestMismatch {
        /// Expected hex digest from policy.
        expected: String,
        /// Actual hex digest of the parsed blocklist.
        actual: String,
    },

    /// Header offsets or section sizes are out of bounds or inconsistent.
    #[error("corrupt blocklist layout: {0}")]
    CorruptLayout(String),

    /// Too many distinct categories (`> 64`) for the 64-bit bitmask.
    #[error("too many blocklist categories: {0} (maximum {MAX_BLOCKLIST_CATEGORIES})")]
    TooManyCategories(usize),

    /// Invalid category name (empty or > 255 bytes).
    #[error("invalid category name: {0}")]
    InvalidCategory(String),

    /// Invalid domain rule syntax.
    #[error("invalid domain rule: {0}")]
    InvalidDomain(String),
}

/// One rule in a [`BlocklistBuilder`]. A list can have a million, so it holds no text of its own.
#[derive(Debug, Clone, Copy)]
struct Rule {
    /// Where the reversed name starts in [`BlocklistBuilder::names`].
    start: u32,
    len: u8,
    kind: u8,
    /// Bit `1 << i` stands for the category `i` of [`BlocklistBuilder::categories`].
    categories: u64,
}

/// Deterministic builder for compiling domain rules into a `lists.blk` binary artifact.
///
/// It keeps all names in one buffer, so that a server with little memory can compile a list.
#[derive(Debug, Default, Clone)]
pub struct BlocklistBuilder {
    /// In the order in which they came.
    categories: Vec<String>,
    /// The reversed names of the rules, one after the other.
    names: Vec<u8>,
    /// In the order in which they came. The same name and kind can be there more than once.
    rules: Vec<Rule>,
}

impl BlocklistBuilder {
    /// Create an empty blocklist builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an exact (`bad.example.test`) or wildcard (`*.explicit-mirror.test`) rule under `category`.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError::InvalidCategory`] or [`BlocklistError::InvalidDomain`] for invalid input, and
    /// [`BlocklistError::TooManyCategories`] for the 65th category.
    pub fn add_rule(&mut self, pattern: &str, category: &str) -> Result<(), BlocklistError> {
        let categories = self.category_bit(category)?;
        self.add_rule_in(pattern, categories)
    }

    /// The bit of a category, which is added if it is new.
    pub(crate) fn category_bit(&mut self, category: &str) -> Result<u64, BlocklistError> {
        let name = normalize_category(category)?;
        let index = if let Some(index) = self.categories.iter().position(|c| *c == name) {
            index
        } else if self.categories.len() == MAX_BLOCKLIST_CATEGORIES {
            return Err(BlocklistError::TooManyCategories(
                MAX_BLOCKLIST_CATEGORIES + 1,
            ));
        } else {
            self.categories.push(name);
            self.categories.len() - 1
        };
        Ok(1 << index)
    }

    /// Add a rule under several categories, given as bits from [`Self::category_bit`].
    pub(crate) fn add_rule_in(
        &mut self,
        pattern: &str,
        categories: u64,
    ) -> Result<(), BlocklistError> {
        let (reversed, kind) = normalize_and_reverse_rule(pattern)?;
        let len = u8::try_from(reversed.len())
            .map_err(|_| BlocklistError::InvalidDomain(pattern.to_owned()))?;
        self.push(reversed.as_bytes(), len, kind, categories)
    }

    fn push(
        &mut self,
        reversed: &[u8],
        len: u8,
        kind: u8,
        categories: u64,
    ) -> Result<(), BlocklistError> {
        let start = u32::try_from(self.names.len())
            .map_err(|_| BlocklistError::CorruptLayout("string pool exceeds 4 GiB".to_owned()))?;
        self.names.extend_from_slice(reversed);
        self.rules.push(Rule {
            start,
            len,
            kind,
            categories,
        });
        Ok(())
    }

    /// Add every rule of `other`.
    pub(crate) fn append(&mut self, other: &Self) -> Result<(), BlocklistError> {
        let mut bits = Vec::with_capacity(other.categories.len());
        for category in &other.categories {
            bits.push(self.category_bit(category)?);
        }
        self.names.reserve(other.names.len());
        self.rules.reserve(other.rules.len());
        for rule in &other.rules {
            let categories = bits
                .iter()
                .enumerate()
                .filter(|(index, _)| rule.categories & (1 << index) != 0)
                .fold(0, |all, (_, bit)| all | bit);
            self.push(other.reversed(rule), rule.len, rule.kind, categories)?;
        }
        Ok(())
    }

    /// The rules as they are written in a list, such as `example.com` and `*.example.com`.
    pub(crate) fn patterns(&self) -> impl Iterator<Item = String> + '_ {
        self.rules
            .iter()
            .map(|rule| pattern(self.reversed(rule), rule.kind))
    }

    fn reversed(&self, rule: &Rule) -> &[u8] {
        let start = rule.start as usize;
        &self.names[start..start + usize::from(rule.len)]
    }

    fn key(&self, rule: &Rule) -> (&[u8], u8) {
        (self.reversed(rule), rule.kind)
    }

    /// The places in [`Self::rules`], in the order of a compiled list. Rules with the same name and kind are
    /// neighbours.
    fn sorted(&self) -> Result<Vec<u32>, BlocklistError> {
        let count = u32::try_from(self.rules.len())
            .map_err(|_| BlocklistError::CorruptLayout("entry count exceeds u32".to_owned()))?;
        let mut order: Vec<u32> = (0..count).collect();
        order.sort_unstable_by_key(|&index| self.key(self.rule(index)));
        Ok(order)
    }

    fn rule(&self, index: u32) -> &Rule {
        &self.rules[index as usize]
    }

    /// Parse a newline-delimited list of rules using `default_category` when a line has no explicit category.
    ///
    /// Supported line formats:
    /// - `# comment` or blank lines (ignored)
    /// - `bad.example.test` or `*.explicit-mirror.test` (uses `default_category`)
    /// - `0.0.0.0 bad.example.test` or `127.0.0.1 bad.example.test` (hosts-file format)
    /// - `category<TAB>domain` or `category,domain` (explicit per-line category)
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError`] if a non-comment line contains an invalid domain or category.
    pub fn add_text_list(
        &mut self,
        content: &str,
        default_category: &str,
    ) -> Result<usize, BlocklistError> {
        let mut added = 0usize;
        for raw_line in content.lines() {
            // Strip inline comments.
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }

            let (cat, pattern) = if let Some((left, right)) = line.split_once('\t') {
                (left.trim(), right.trim())
            } else if let Some((left, right)) = line.split_once(',') {
                (left.trim(), right.trim())
            } else {
                let mut parts = line.split_whitespace();
                match (parts.next(), parts.next()) {
                    (Some("0.0.0.0" | "127.0.0.1" | "::" | "::1"), Some(host)) => {
                        (default_category, host)
                    }
                    (Some(host), None) => (default_category, host),
                    (Some(cat), Some(host)) => (cat, host),
                    _ => continue,
                }
            };

            if matches!(
                pattern.to_ascii_lowercase().as_str(),
                "localhost" | "localhost.localdomain" | "broadcasthost" | "ip6-localhost"
            ) {
                continue;
            }

            self.add_rule(pattern, cat)?;
            added += 1;
        }
        Ok(added)
    }

    /// Remove every rule whose name, without a leading `*.`, is `unwanted`, and return these names in order.
    /// A category without any other rule goes too.
    pub(crate) fn remove_names(&mut self, unwanted: impl Fn(&str) -> bool) -> Vec<String> {
        let mut removed = BTreeSet::new();
        let names = &self.names;
        self.rules.retain(|rule| {
            let start = rule.start as usize;
            let name = readable_name(&names[start..start + usize::from(rule.len)]);
            let keep = !unwanted(&name);
            if !keep {
                removed.insert(name);
            }
            keep
        });
        removed.into_iter().collect()
    }

    /// Compile into a deterministic `lists.blk` byte vector.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError`] if the output exceeds `u32` offsets.
    pub fn build(&self) -> Result<Vec<u8>, BlocklistError> {
        // The categories that a rule uses, sorted by name.
        let used = self.rules.iter().fold(0, |all, rule| all | rule.categories);
        let mut categories: Vec<(&str, usize)> = self
            .categories
            .iter()
            .enumerate()
            .filter(|(index, _)| used & (1 << index) != 0)
            .map(|(index, name)| (name.as_str(), index))
            .collect();
        categories.sort_unstable();
        let mask_of = |bits: u64| {
            let sorted = categories.iter().enumerate();
            sorted.fold(0u64, |mask, (new, &(_, old))| {
                mask | (bits >> old & 1) << new
            })
        };

        // Rules with the same name and kind become one entry. An exact entry and a wildcard share their name.
        let order = self.sorted()?;
        let entries = || order.chunk_by(|&a, &b| self.key(self.rule(a)) == self.key(self.rule(b)));
        let names =
            order.chunk_by(|&a, &b| self.reversed(self.rule(a)) == self.reversed(self.rule(b)));
        let names_len: usize = names.map(|same| usize::from(self.rule(same[0]).len)).sum();
        let entry_count = entries().count();
        let categories_len: usize = categories.iter().map(|(name, _)| 1 + name.len()).sum();

        let entries_offset = BLOCKLIST_HEADER_LEN + categories_len;
        let strings_offset = entries_offset + entry_count * BLOCKLIST_ENTRY_LEN;
        let too_large = |_| BlocklistError::CorruptLayout("the list exceeds 4 GiB".to_owned());
        let section = |offset: usize| u32::try_from(offset).map_err(too_large);
        let category_count = u16::try_from(categories.len())
            .map_err(|_| BlocklistError::TooManyCategories(categories.len()))?;

        // Everything goes into one buffer of the right size.
        let mut out = Vec::with_capacity(strings_offset + names_len);
        out.extend_from_slice(&BLOCKLIST_MAGIC);
        out.extend_from_slice(&category_count.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&section(entry_count)?.to_le_bytes());
        out.extend_from_slice(&section(BLOCKLIST_HEADER_LEN)?.to_le_bytes());
        out.extend_from_slice(&section(entries_offset)?.to_le_bytes());
        out.extend_from_slice(&section(strings_offset)?.to_le_bytes());
        // Four reserved bytes, and the digest, which is known at the end.
        out.resize(BLOCKLIST_HEADER_LEN, 0);

        for (name, _) in &categories {
            let len = u8::try_from(name.len())
                .map_err(|_| BlocklistError::InvalidCategory((*name).to_owned()))?;
            out.push(len);
            out.extend_from_slice(name.as_bytes());
        }

        let mut strings_len = 0;
        let mut previous: Option<(&[u8], u32)> = None;
        for same in entries() {
            let rule = self.rule(same[0]);
            let name = self.reversed(rule);
            let start = match previous {
                Some((previous, start)) if previous == name => start,
                _ => {
                    let start = section(strings_len)?;
                    strings_len += name.len();
                    start
                }
            };
            previous = Some((name, start));
            let bits = same.iter().fold(0, |all, &i| all | self.rule(i).categories);
            out.extend_from_slice(&start.to_le_bytes());
            out.push(rule.len);
            out.push(rule.kind);
            out.extend_from_slice(&mask_of(bits).to_le_bytes());
        }

        let mut previous: Option<&[u8]> = None;
        for &index in &order {
            let name = self.reversed(self.rule(index));
            if previous != Some(name) {
                out.extend_from_slice(name);
            }
            previous = Some(name);
        }

        let digest: [u8; 32] = Sha256::digest(&out[BLOCKLIST_HEADER_LEN..]).into();
        out[32..BLOCKLIST_HEADER_LEN].copy_from_slice(&digest);
        Ok(out)
    }
}

/// A rule as it is written in a list, from its reversed name.
fn pattern(reversed: &[u8], kind: u8) -> String {
    let name = readable_name(reversed);
    if kind == ENTRY_KIND_WILDCARD {
        format!("*.{name}")
    } else {
        name
    }
}

/// The name of a site from its reversed labels.
fn readable_name(reversed: &[u8]) -> String {
    let reversed = String::from_utf8_lossy(reversed);
    Vec::from_iter(reversed.rsplit('.')).join(".")
}

/// Zero-copy, zero-allocation query view over a verified `lists.blk` byte slice.
///
/// Suitable for direct `mmap` usage inside iOS/macOS Network Extensions (`< 20 MB` RAM cap)
/// and Android `VpnService`.
#[derive(Debug, Clone, Copy)]
pub struct BlocklistRef<'a> {
    data: &'a [u8],
    category_count: usize,
    entry_count: usize,
    categories_offset: usize,
    entries_offset: usize,
    strings_offset: usize,
    payload_sha256: [u8; 32],
    /// Pre-parsed slices into `data` for O(1) zero-alloc category name lookup (up to 64).
    categories: [&'a str; MAX_BLOCKLIST_CATEGORIES],
}

impl<'a> BlocklistRef<'a> {
    /// Parse and cryptographically verify a `lists.blk` byte slice.
    ///
    /// Rejects truncated buffers, invalid magic (`!= VBLK0001`), payload SHA-256 mismatch,
    /// out-of-bounds section offsets, or malformed category/string records.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError`] on any integrity or structural validation failure.
    pub fn parse(data: &'a [u8]) -> Result<Self, BlocklistError> {
        if data.len() < BLOCKLIST_HEADER_LEN {
            return Err(BlocklistError::Truncated(data.len()));
        }
        if data[0..8] != BLOCKLIST_MAGIC {
            return Err(BlocklistError::InvalidMagic);
        }

        let category_count = usize::from(read_u16_le(data, 8));
        if category_count > MAX_BLOCKLIST_CATEGORIES {
            return Err(BlocklistError::TooManyCategories(category_count));
        }

        let entry_count = read_u32_le(data, 12) as usize;
        let categories_offset = read_u32_le(data, 16) as usize;
        let entries_offset = read_u32_le(data, 20) as usize;
        let strings_offset = read_u32_le(data, 24) as usize;

        if categories_offset != BLOCKLIST_HEADER_LEN
            || entries_offset < categories_offset
            || strings_offset < entries_offset
            || strings_offset > data.len()
        {
            return Err(BlocklistError::CorruptLayout(
                "invalid section offsets".to_owned(),
            ));
        }

        let expected_entries_bytes = entry_count
            .checked_mul(BLOCKLIST_ENTRY_LEN)
            .ok_or_else(|| BlocklistError::CorruptLayout("entry byte size overflow".to_owned()))?;
        if entries_offset + expected_entries_bytes != strings_offset {
            return Err(BlocklistError::CorruptLayout(
                "entries section length does not match entry_count".to_owned(),
            ));
        }

        // Verify SHA-256 payload digest before trusting table contents.
        let mut payload_sha256 = [0u8; 32];
        payload_sha256.copy_from_slice(&data[32..64]);
        let computed: [u8; 32] = Sha256::digest(&data[BLOCKLIST_HEADER_LEN..]).into();
        if computed != payload_sha256 {
            return Err(BlocklistError::ChecksumMismatch);
        }

        // Parse category table strictly within [categories_offset..entries_offset].
        let mut categories = [""; MAX_BLOCKLIST_CATEGORIES];
        let mut cursor = categories_offset;
        for slot in categories.iter_mut().take(category_count) {
            if cursor >= entries_offset {
                return Err(BlocklistError::CorruptLayout(
                    "truncated category table".to_owned(),
                ));
            }
            let len = usize::from(data[cursor]);
            cursor += 1;
            if len == 0 || cursor + len > entries_offset {
                return Err(BlocklistError::CorruptLayout(
                    "invalid category entry length".to_owned(),
                ));
            }
            let name = std::str::from_utf8(&data[cursor..cursor + len])
                .map_err(|_| BlocklistError::CorruptLayout("non-UTF-8 category name".to_owned()))?;
            *slot = name;
            cursor += len;
        }
        if cursor != entries_offset {
            return Err(BlocklistError::CorruptLayout(
                "trailing bytes in category table".to_owned(),
            ));
        }

        check_entries(data, entries_offset, strings_offset, entry_count)?;

        Ok(Self {
            data,
            category_count,
            entry_count,
            categories_offset,
            entries_offset,
            strings_offset,
            payload_sha256,
            categories,
        })
    }

    /// Check that the list holds only names that sites and categories can have, and that each category is
    /// used. [`Self::parse`] accepts other bytes in a name, and they match nothing.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError::CorruptLayout`] or [`BlocklistError::InvalidCategory`] otherwise.
    pub fn check_names(&self) -> Result<(), BlocklistError> {
        let is_plain =
            |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_');
        for name in self.categories() {
            if name.len() > MAX_CATEGORY_NAME_LEN || !name.bytes().all(is_plain) {
                return Err(BlocklistError::InvalidCategory((*name).to_owned()));
            }
        }
        if !self.categories().is_sorted_by(|a, b| a < b) {
            return Err(BlocklistError::CorruptLayout(
                "the categories are not sorted".to_owned(),
            ));
        }
        let strings = &self.data[self.strings_offset..];
        let mut used = 0;
        for index in 0..self.entry_count {
            let base = self.entries_offset + index * BLOCKLIST_ENTRY_LEN;
            let start = read_u32_le(self.data, base) as usize;
            let site = &strings[start..start + usize::from(self.data[base + 4])];
            let is_label =
                |label: &[u8]| matches!(label.len(), 1..=63) && label.iter().copied().all(is_plain);
            if site.len() > MAX_DOMAIN_LEN || !site.split(|&b| b == b'.').all(is_label) {
                return Err(BlocklistError::CorruptLayout(format!(
                    "entry {index} is not the name of a site"
                )));
            }
            used |= read_u64_le(self.data, base + 6);
        }
        let declared = (0..self.category_count).fold(0, |mask, index| mask | 1u64 << index);
        if used != declared {
            return Err(BlocklistError::CorruptLayout(
                "the entries do not use the categories of the list".to_owned(),
            ));
        }
        Ok(())
    }

    /// Raw 32-byte SHA-256 payload digest stored in the header.
    #[must_use]
    pub const fn payload_sha256(&self) -> &[u8; 32] {
        &self.payload_sha256
    }

    /// Lowercase hex SHA-256 payload digest matching `PolicyBundle.categories.list_bundle_sha256`.
    #[must_use]
    pub fn payload_sha256_hex(&self) -> String {
        let mut hex = String::with_capacity(64);
        for b in self.payload_sha256 {
            let _ = write!(hex, "{b:02x}");
        }
        hex
    }

    /// Verify that this blocklist's payload digest matches `expected_hex` (case-insensitive).
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError::BundleDigestMismatch`] if the digest differs.
    pub fn verify_expected_sha256(&self, expected_hex: &str) -> Result<(), BlocklistError> {
        let actual = self.payload_sha256_hex();
        if actual.eq_ignore_ascii_case(expected_hex.trim()) {
            Ok(())
        } else {
            Err(BlocklistError::BundleDigestMismatch {
                expected: expected_hex.trim().to_ascii_lowercase(),
                actual,
            })
        }
    }

    /// Total serialized size in bytes.
    #[must_use]
    pub const fn byte_len(&self) -> usize {
        self.data.len()
    }

    /// Byte offset of the category table (always `64`).
    #[must_use]
    pub const fn categories_offset(&self) -> usize {
        self.categories_offset
    }

    /// Total number of domain entries in the sorted index.
    #[must_use]
    pub const fn entry_count(&self) -> usize {
        self.entry_count
    }

    /// Slice of category names present in this blocklist (index `i` corresponds to bit `1 << i`).
    #[must_use]
    pub fn categories(&self) -> &[&'a str] {
        &self.categories[..self.category_count]
    }

    /// Return the bitmask for a single category name (zero-allocation, ASCII case-insensitive).
    #[must_use]
    pub fn category_bitmask(&self, category: &str) -> u64 {
        let trimmed = category.trim();
        for (idx, &cat) in self.categories().iter().enumerate() {
            if cat.eq_ignore_ascii_case(trimmed) {
                return 1u64 << idx;
            }
        }
        0
    }

    /// Compute the combined category bitmask for an iterator of category names (zero-allocation).
    #[must_use]
    pub fn mask_for_categories<'b, I>(&self, categories: I) -> u64
    where
        I: IntoIterator<Item = &'b str>,
    {
        let mut mask = 0u64;
        for cat in categories {
            mask |= self.category_bitmask(cat);
        }
        mask
    }

    /// Query `domain` against the sorted reverse-label table with **zero heap allocations**.
    ///
    /// Matches:
    /// 1. Exact entries for `domain`;
    /// 2. Wildcard entries for `domain` itself (`*.example.test` matches `example.test`);
    /// 3. Wildcard entries for every ancestor suffix (`*.example.test` matches `a.b.example.test`).
    ///
    /// Returns the union (`OR`) of all matched category bitmasks (`0` if unmatched).
    #[must_use]
    pub fn lookup_mask(&self, domain: &str) -> u64 {
        if self.entry_count == 0 {
            return 0;
        }
        let mut rev_buf = [0u8; MAX_DOMAIN_LEN + 1];
        let Some(rev_len) = reverse_domain_into_buf(domain, &mut rev_buf) else {
            return 0;
        };
        let rev = &rev_buf[..rev_len];

        // An exact match on the full domain, and wildcards.
        self.binary_search_entry(rev, ENTRY_KIND_EXACT).unwrap_or(0) | self.wildcard_mask(rev)
    }

    /// The categories of the wildcard entries that cover a reversed name and everything below it.
    fn wildcard_mask(&self, rev: &[u8]) -> u64 {
        // `*.example.test` covers `example.test` itself.
        let mut mask = self
            .binary_search_entry(rev, ENTRY_KIND_WILDCARD)
            .unwrap_or(0);

        // Every parent domain prefix in reverse-label order.
        // For `test.explicit-mirror.sub`, parent prefixes are `test` and `test.explicit-mirror`.
        for (idx, &byte) in rev.iter().enumerate() {
            if byte == b'.'
                && idx > 0
                && let Some(m) = self.binary_search_entry(&rev[..idx], ENTRY_KIND_WILDCARD)
            {
                mask |= m;
            }
        }

        mask
    }

    /// The number of entries in each of [`Self::categories`], in the same order.
    #[must_use]
    pub fn entries_per_category(&self) -> Vec<usize> {
        self.count_per_category(|_, _, categories| categories)
    }

    /// For each of [`Self::categories`], how many of its entries `other` does not block in that category. An entry
    /// counts as blocked if another one covers it, such as `*.example.test` for `www.example.test`.
    #[must_use]
    pub fn entries_missing_in(&self, other: &BlocklistRef<'_>) -> Vec<usize> {
        self.count_per_category(self.missing_in(other))
    }

    /// For each of [`Self::categories`], at most `most` of the entries that [`Self::entries_missing_in`] counts, taken
    /// evenly from the whole list.
    #[must_use]
    pub fn examples_missing_in(&self, other: &BlocklistRef<'_>, most: usize) -> Vec<Vec<String>> {
        let counts = self.entries_missing_in(other);
        let missing = self.missing_in(other);
        let mut seen = vec![0; counts.len()];
        let mut examples = vec![Vec::new(); counts.len()];
        if most == 0 {
            return examples;
        }
        for index in 0..self.entry_count {
            let (reversed, kind, categories) = self.entry_key_and_mask(index);
            let categories = missing(reversed, kind, categories);
            for (category, count) in counts.iter().enumerate() {
                if categories & (1 << category) == 0 {
                    continue;
                }
                if usize::is_multiple_of(seen[category], count.div_ceil(most)) {
                    examples[category].push(pattern(reversed, kind));
                }
                seen[category] += 1;
            }
        }
        examples
    }

    /// Which of the categories of an entry of this list do not block it in `other`.
    fn missing_in<'b>(
        &'b self,
        other: &'b BlocklistRef<'_>,
    ) -> impl Fn(&[u8], u8, u64) -> u64 + 'b {
        let theirs: Vec<u64> = self
            .categories()
            .iter()
            .map(|category| other.category_bitmask(category))
            .collect();
        move |reversed, kind, categories| {
            let mut found = other.wildcard_mask(reversed);
            if kind == ENTRY_KIND_EXACT {
                found |= other
                    .binary_search_entry(reversed, ENTRY_KIND_EXACT)
                    .unwrap_or(0);
            }
            let covered = theirs.iter().enumerate();
            let covered = covered.filter(|(_, their)| found & **their != 0);
            covered.fold(categories, |missing, (index, _)| missing & !(1 << index))
        }
    }

    /// Count the entries by the categories that `counted` returns for the name, the kind and the categories of each.
    fn count_per_category(&self, counted: impl Fn(&[u8], u8, u64) -> u64) -> Vec<usize> {
        let mut counts = vec![0; self.category_count];
        for index in 0..self.entry_count {
            let (reversed, kind, categories) = self.entry_key_and_mask(index);
            let categories = counted(reversed, kind, categories);
            for (category, count) in counts.iter_mut().enumerate() {
                *count += usize::from(categories & (1 << category) != 0);
            }
        }
        counts
    }

    /// Return the first denied category name matching `domain` under `denied_mask` with
    /// **zero heap allocations**.
    #[must_use]
    pub fn first_matching_category(&self, domain: &str, denied_mask: u64) -> Option<&'a str> {
        if denied_mask == 0 {
            return None;
        }
        let hit = self.lookup_mask(domain) & denied_mask;
        if hit == 0 {
            return None;
        }
        let idx = hit.trailing_zeros() as usize;
        self.categories().get(idx).copied()
    }

    /// Resolve a bitmask into borrowed category name slices.
    #[must_use]
    pub fn categories_for_mask(&self, mask: u64) -> Vec<&'a str> {
        let mut out = Vec::new();
        for (idx, &cat) in self.categories().iter().enumerate() {
            if (mask & (1u64 << idx)) != 0 {
                out.push(cat);
            }
        }
        out
    }

    fn entry_key_and_mask(&self, idx: usize) -> (&'a [u8], u8, u64) {
        let base = self.entries_offset + idx * BLOCKLIST_ENTRY_LEN;
        let str_off = read_u32_le(self.data, base) as usize;
        let str_len = usize::from(self.data[base + 4]);
        let kind = self.data[base + 5];
        let mask = read_u64_le(self.data, base + 6);
        let start = self.strings_offset + str_off;
        (&self.data[start..start + str_len], kind, mask)
    }

    fn binary_search_entry(&self, rev_domain: &[u8], kind: u8) -> Option<u64> {
        let mut lo = 0usize;
        let mut hi = self.entry_count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let (entry_dom, entry_kind, entry_mask) = self.entry_key_and_mask(mid);
            match entry_dom
                .cmp(rev_domain)
                .then_with(|| entry_kind.cmp(&kind))
            {
                Ordering::Equal => return Some(entry_mask),
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }
        None
    }
}

/// A verified `lists.blk` that owns its bytes, for a process that keeps one list for many lookups.
///
/// The checksum and the structure are checked once, when it is parsed. [`Self::view`] does not repeat that.
#[derive(Debug, Clone)]
pub struct Blocklist {
    data: Vec<u8>,
    categories: Vec<String>,
    entry_count: usize,
    categories_offset: usize,
    entries_offset: usize,
    strings_offset: usize,
    payload_sha256: [u8; 32],
}

impl Blocklist {
    /// Verify `data` as [`BlocklistRef::parse`] does, and keep it.
    ///
    /// # Errors
    ///
    /// Returns [`BlocklistError`] on any integrity or structural validation failure.
    pub fn parse(data: Vec<u8>) -> Result<Self, BlocklistError> {
        let parsed = BlocklistRef::parse(&data)?;
        let categories = parsed.categories().iter().map(|&c| c.to_owned()).collect();
        let BlocklistRef {
            entry_count,
            categories_offset,
            entries_offset,
            strings_offset,
            payload_sha256,
            ..
        } = parsed;
        Ok(Self {
            data,
            categories,
            entry_count,
            categories_offset,
            entries_offset,
            strings_offset,
            payload_sha256,
        })
    }

    /// The list for lookups.
    #[must_use]
    pub fn view(&self) -> BlocklistRef<'_> {
        let mut categories = [""; MAX_BLOCKLIST_CATEGORIES];
        for (slot, name) in categories.iter_mut().zip(&self.categories) {
            *slot = name;
        }
        BlocklistRef {
            data: &self.data,
            category_count: self.categories.len(),
            entry_count: self.entry_count,
            categories_offset: self.categories_offset,
            entries_offset: self.entries_offset,
            strings_offset: self.strings_offset,
            payload_sha256: self.payload_sha256,
            categories,
        }
    }
}

/// Reverse a normalized domain's DNS labels into a stack buffer with **zero heap allocations**.
///
/// Example: `"Sub.Example.TEST."` -> `b"test.example.sub"`.
/// Returns `None` if the domain is empty, malformed (empty label), or exceeds 253 bytes.
#[must_use]
pub fn reverse_domain_into_buf(domain: &str, out: &mut [u8]) -> Option<usize> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_DOMAIN_LEN || trimmed.len() > out.len() {
        return None;
    }

    let bytes = trimmed.as_bytes();
    let mut write_pos = 0usize;
    let mut end = bytes.len();

    while end > 0 {
        let mut start = end;
        while start > 0 && bytes[start - 1] != b'.' {
            start -= 1;
        }
        let label = &bytes[start..end];
        if label.is_empty() {
            return None;
        }
        if write_pos > 0 {
            out[write_pos] = b'.';
            write_pos += 1;
        }
        for &b in label {
            out[write_pos] = b.to_ascii_lowercase();
            write_pos += 1;
        }
        if start == 0 {
            break;
        }
        end = start - 1;
        if end == 0 {
            // Leading dot (e.g., ".example.com")
            return None;
        }
    }

    Some(write_pos)
}

/// Check the reserved bytes and the entries. The entries have to be sorted, because lookups search them, and
/// the names stored once each in the same order, with nothing left over.
fn check_entries(
    data: &[u8],
    entries_offset: usize,
    strings_offset: usize,
    entry_count: usize,
) -> Result<(), BlocklistError> {
    if data[10..12] != [0; 2] || data[28..32] != [0; 4] {
        return Err(BlocklistError::CorruptLayout(
            "reserved bytes are used".to_owned(),
        ));
    }
    let strings_len = data.len() - strings_offset;
    let strings = &data[strings_offset..];
    let mut strings_used = 0;
    let mut previous: Option<(&[u8], u8)> = None;
    for idx in 0..entry_count {
        let base = entries_offset + idx * BLOCKLIST_ENTRY_LEN;
        let str_off = read_u32_le(data, base) as usize;
        let str_len = usize::from(data[base + 4]);
        let kind = data[base + 5];
        if str_len == 0 || str_off.saturating_add(str_len) > strings_len {
            return Err(BlocklistError::CorruptLayout(format!(
                "entry {idx} string bounds out of range"
            )));
        }
        if kind != ENTRY_KIND_EXACT && kind != ENTRY_KIND_WILDCARD {
            return Err(BlocklistError::CorruptLayout(format!(
                "entry {idx} has invalid kind {kind}"
            )));
        }
        let name = &strings[str_off..str_off + str_len];
        if previous.is_some_and(|previous| previous >= (name, kind)) {
            return Err(BlocklistError::CorruptLayout(format!(
                "entry {idx} is not sorted"
            )));
        }
        if previous.is_none_or(|(previous, _)| previous != name) {
            strings_used += str_len;
        }
        if str_off + str_len != strings_used {
            return Err(BlocklistError::CorruptLayout(format!(
                "the name of entry {idx} is not in its place"
            )));
        }
        previous = Some((name, kind));
    }
    if strings_used != strings_len {
        return Err(BlocklistError::CorruptLayout(
            "there are bytes that belong to no entry".to_owned(),
        ));
    }
    Ok(())
}

fn normalize_category(category: &str) -> Result<String, BlocklistError> {
    let norm = category.trim().to_ascii_lowercase();
    if norm.is_empty() || norm.len() > 255 {
        return Err(BlocklistError::InvalidCategory(category.to_owned()));
    }
    Ok(norm)
}

fn normalize_and_reverse_rule(pattern: &str) -> Result<(String, u8), BlocklistError> {
    let trimmed = pattern.trim().trim_end_matches('.');
    let (domain_part, kind) = if let Some(rest) = trimmed.strip_prefix("*.") {
        (rest.trim_start_matches('.'), ENTRY_KIND_WILDCARD)
    } else {
        (trimmed, ENTRY_KIND_EXACT)
    };

    let mut buf = [0u8; MAX_DOMAIN_LEN + 1];
    let len = reverse_domain_into_buf(domain_part, &mut buf)
        .ok_or_else(|| BlocklistError::InvalidDomain(pattern.to_owned()))?;
    let rev = std::str::from_utf8(&buf[..len])
        .map_err(|_| BlocklistError::InvalidDomain(pattern.to_owned()))?
        .to_owned();
    Ok((rev, kind))
}

fn read_u16_le(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn read_u32_le(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
    ])
}

fn read_u64_le(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        data[offset],
        data[offset + 1],
        data[offset + 2],
        data[offset + 3],
        data[offset + 4],
        data[offset + 5],
        data[offset + 6],
        data[offset + 7],
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_uploaded_list_holds_only_plain_names() {
        let check = |rules: &[(&str, &str)]| {
            let mut builder = BlocklistBuilder::new();
            for (rule, category) in rules {
                builder.add_rule(rule, category).expect("rule");
            }
            let bytes = builder.build().expect("build");
            BlocklistRef::parse(&bytes).expect("parse").check_names()
        };
        assert_eq!(check(&[]), Ok(()));
        assert_eq!(
            check(&[("a_1.te-st", "adult"), ("*.b.test", "proxy-bypass")]),
            Ok(())
        );
        let long_label = format!("{}.test", "a".repeat(64));
        let long_category = "a".repeat(65);
        for (rule, category) in [
            ("b\u{fc}cher.test", "adult"),
            ("a b.test", "adult"),
            (long_label.as_str(), "adult"),
            ("a.test", "two words"),
            ("a.test", long_category.as_str()),
        ] {
            assert!(check(&[(rule, category)]).is_err(), "{rule} {category}");
        }

        // An entry of no category, or of one that is not declared.
        let mut builder = BlocklistBuilder::new();
        builder.add_rule("a.test", "adult").expect("rule");
        let good = builder.build().expect("build");
        let categories_at = BlocklistRef::parse(&good).expect("parse").entries_offset + 6;
        for categories in [0, 3] {
            let mut bytes = good.clone();
            bytes[categories_at] = categories;
            let digest: [u8; 32] = Sha256::digest(&bytes[BLOCKLIST_HEADER_LEN..]).into();
            bytes[32..64].copy_from_slice(&digest);
            let list = BlocklistRef::parse(&bytes).expect("parse");
            assert!(list.check_names().is_err());
        }
    }

    #[test]
    fn a_list_has_exactly_one_layout() {
        let mut builder = BlocklistBuilder::new();
        for (rule, category) in [
            ("a.test", "adult"),
            ("*.a.test", "gambling"),
            ("b.test", "adult"),
        ] {
            builder.add_rule(rule, category).expect("rule");
        }
        let good = builder.build().expect("build");
        BlocklistRef::parse(&good).expect("parse");
        BlocklistRef::parse(&BlocklistBuilder::new().build().expect("build")).expect("parse");
        let entries = BlocklistRef::parse(&good).expect("parse").entries_offset;

        let refused = |bytes: &[u8]| {
            let error = BlocklistRef::parse(bytes).expect_err("refuse");
            assert!(matches!(error, BlocklistError::CorruptLayout(_)), "{error}");
        };
        for entry_count in 0..=6u8 {
            for category_count in 0..=3u8 {
                for start in BLOCKLIST_HEADER_LEN..good.len() {
                    let strings = start + usize::from(entry_count) * BLOCKLIST_ENTRY_LEN;
                    let is_original = (entry_count, category_count, start) == (3, 2, entries);
                    if strings > good.len() || is_original {
                        continue;
                    }
                    let mut bytes = good.clone();
                    bytes[8] = category_count;
                    bytes[12] = entry_count;
                    bytes[20] = u8::try_from(start).expect("small");
                    bytes[24] = u8::try_from(strings).expect("small");
                    refused(&bytes);
                }
            }
        }
        for reserved in [10, 31] {
            let mut bytes = good.clone();
            bytes[reserved] = 1;
            refused(&bytes);
        }
        // Content that no builder makes, with the right checksum.
        let mut longer = good.clone();
        longer.push(b'x');
        let mut unsorted = good;
        unsorted[entries + 5] = ENTRY_KIND_WILDCARD;
        for mut bytes in [longer, unsorted] {
            let digest: [u8; 32] = Sha256::digest(&bytes[BLOCKLIST_HEADER_LEN..]).into();
            bytes[32..64].copy_from_slice(&digest);
            refused(&bytes);
        }
    }

    #[test]
    fn exact_wildcard_and_category_filtering_work_deterministically() {
        let mut builder = BlocklistBuilder::new();
        builder
            .add_rule("example-adult.test", "adult")
            .expect("add exact");
        builder
            .add_rule("*.explicit-mirror.test", "explicit-video")
            .expect("add wildcard");
        builder
            .add_rule("*.proxy.example", "proxy-bypass")
            .expect("add proxy wildcard");
        builder
            .add_rule("casino.example.test", "gambling")
            .expect("add gambling");
        // Same domain in two categories
        builder
            .add_rule("example-adult.test", "explicit-video")
            .expect("add second category");

        let bytes1 = builder.build().expect("build 1");
        let bytes2 = builder.build().expect("build 2");
        assert_eq!(
            bytes1, bytes2,
            "lists.blk output must be 100% deterministic"
        );

        let bl = BlocklistRef::parse(&bytes1).expect("parse valid lists.blk");
        assert_eq!(bl.entry_count(), 4);
        assert_eq!(
            bl.categories(),
            &["adult", "explicit-video", "gambling", "proxy-bypass"]
        );

        // Exact match returns both categories
        let exact_mask = bl.lookup_mask("EXAMPLE-ADULT.TEST.");
        assert_eq!(
            bl.categories_for_mask(exact_mask),
            vec!["adult", "explicit-video"]
        );
        // Subdomain of exact-only entry must NOT match
        assert_eq!(bl.lookup_mask("sub.example-adult.test"), 0);

        // Wildcard matches bare domain AND arbitrary nested subdomains
        let wild_bare = bl.lookup_mask("explicit-mirror.test");
        assert_eq!(bl.categories_for_mask(wild_bare), vec!["explicit-video"]);
        let wild_sub = bl.lookup_mask("cdn.a.b.explicit-mirror.test");
        assert_eq!(bl.categories_for_mask(wild_sub), vec!["explicit-video"]);

        // Category filtering respects denied_mask
        let deny_adult_only = bl.mask_for_categories(["adult"]);
        assert_eq!(
            bl.first_matching_category("example-adult.test", deny_adult_only),
            Some("adult")
        );
        assert_eq!(
            bl.first_matching_category("casino.example.test", deny_adult_only),
            None
        );

        let deny_gambling = bl.mask_for_categories(["gambling", "proxy-bypass"]);
        assert_eq!(
            bl.first_matching_category("casino.example.test", deny_gambling),
            Some("gambling")
        );
        assert_eq!(
            bl.first_matching_category("vpn.proxy.example", deny_gambling),
            Some("proxy-bypass")
        );

        // Digest verification
        let hex = bl.payload_sha256_hex();
        assert_eq!(hex.len(), 64);
        bl.verify_expected_sha256(&hex)
            .expect("matching digest passes");
        assert!(matches!(
            bl.verify_expected_sha256(
                "0000000000000000000000000000000000000000000000000000000000000000"
            ),
            Err(BlocklistError::BundleDigestMismatch { .. })
        ));
    }

    #[test]
    fn rejects_corrupt_magic_and_checksum_mismatch() {
        let mut builder = BlocklistBuilder::new();
        builder
            .add_rule("bad.example.test", "adult")
            .expect("add rule");
        let valid = builder.build().expect("build");

        // Corrupt magic
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert_eq!(
            BlocklistRef::parse(&bad_magic).unwrap_err(),
            BlocklistError::InvalidMagic
        );

        // Flip 1 bit in payload -> checksum mismatch
        let mut bad_payload = valid.clone();
        let last = bad_payload.len() - 1;
        bad_payload[last] ^= 0x01;
        assert_eq!(
            BlocklistRef::parse(&bad_payload).unwrap_err(),
            BlocklistError::ChecksumMismatch
        );

        // Truncated header
        assert!(matches!(
            BlocklistRef::parse(&valid[..16]),
            Err(BlocklistError::Truncated(16))
        ));
    }

    #[test]
    fn compiles_100k_domains_under_5mb_with_deterministic_lookups() {
        let mut builder = BlocklistBuilder::new();
        let categories = ["adult", "explicit-video", "proxy-bypass", "gambling"];
        for i in 0..100_000u32 {
            let cat = categories[(i % 4) as usize];
            if i % 10 == 0 {
                builder
                    .add_rule(&format!("*.d{i:06}.blk.test"), cat)
                    .expect("add wildcard");
            } else {
                builder
                    .add_rule(&format!("d{i:06}.blk.test"), cat)
                    .expect("add exact");
            }
        }

        let bytes = builder.build().expect("build 100k lists.blk");
        assert!(
            bytes.len() < 5 * 1024 * 1024,
            "100,000-domain lists.blk must stay < 5 MB for iOS NetExt RAM cap, got {} bytes",
            bytes.len()
        );

        let bl = BlocklistRef::parse(&bytes).expect("parse 100k lists.blk");
        assert_eq!(bl.entry_count(), 100_000);

        // Exact hit
        let m1 = bl.lookup_mask("d000001.blk.test");
        assert_eq!(bl.categories_for_mask(m1), vec!["explicit-video"]);
        assert_eq!(bl.lookup_mask("sub.d000001.blk.test"), 0);

        // Wildcard hit on subdomain and bare domain
        let m2 = bl.lookup_mask("cdn.video.d099990.blk.test");
        assert_eq!(bl.categories_for_mask(m2), vec!["proxy-bypass"]);
        let m3 = bl.lookup_mask("d000000.blk.test");
        assert_eq!(bl.categories_for_mask(m3), vec!["adult"]);

        // Clean domain miss
        assert_eq!(bl.lookup_mask("docs.rs"), 0);
        assert_eq!(bl.lookup_mask("d100001.blk.test"), 0);
    }

    // Signed policies name a bundle by this digest, so it must never change for the same rules.
    #[test]
    fn known_answer_bundle_digest() {
        let mut builder = BlocklistBuilder::new();
        builder
            .add_rule("bad.example.test", "adult")
            .expect("add rule");
        let bundle = builder.build().expect("build");
        assert_eq!(
            BlocklistRef::parse(&bundle)
                .expect("parse bundle")
                .payload_sha256_hex(),
            "a04754415f2e0d315b3453e5b5bacc52e752b040f5d90083e3245254bdee4ac0"
        );
    }

    fn list_of(rules: &[(&str, &str)]) -> Vec<u8> {
        let mut builder = BlocklistBuilder::new();
        for (rule, category) in rules {
            builder.add_rule(rule, category).expect("rule");
        }
        builder.build().expect("build")
    }

    #[test]
    fn the_order_of_the_rules_and_repeated_ones_change_nothing() {
        let rules = [
            ("b.test", "gambling"),
            ("*.a.test", "adult"),
            ("a.test", "gambling"),
            ("www.a.test", "adult"),
            ("a.test", "adult"),
        ];
        let once = list_of(&rules);
        let mut again = rules.to_vec();
        again.reverse();
        again.extend(rules);
        assert_eq!(list_of(&again), once);
        let list = BlocklistRef::parse(&once).expect("parse");
        assert_eq!(list.entry_count(), 4);
        assert_eq!(list.lookup_mask("a.test").count_ones(), 2);
    }

    #[test]
    fn joined_builders_make_the_same_list_as_one() {
        let (first, second) = (
            [("a.test", "z"), ("*.b.test", "y")],
            [("a.test", "x"), ("c.test", "z")],
        );
        let builder = |rules: &[(&str, &str)]| {
            let mut builder = BlocklistBuilder::new();
            for (rule, category) in rules {
                builder.add_rule(rule, category).expect("rule");
            }
            builder
        };
        let mut joined = builder(&first);
        joined.append(&builder(&second)).expect("append");
        assert_eq!(
            joined.build().expect("build"),
            list_of(&[first, second].concat())
        );
        let patterns: Vec<String> = joined.patterns().collect();
        assert_eq!(patterns, ["a.test", "*.b.test", "a.test", "c.test"]);
    }

    #[test]
    fn a_65th_category_is_refused() {
        let mut builder = BlocklistBuilder::new();
        for number in 0..MAX_BLOCKLIST_CATEGORIES {
            builder
                .add_rule("a.test", &format!("category-{number}"))
                .expect("rule");
        }
        let bytes = builder.build().expect("build");
        let list = BlocklistRef::parse(&bytes).expect("parse");
        assert_eq!(list.lookup_mask("a.test"), u64::MAX);
        assert_eq!(
            builder.add_rule("a.test", "one-more"),
            Err(BlocklistError::TooManyCategories(65))
        );
    }

    #[test]
    fn two_lists_are_compared_by_what_they_block() {
        let old = list_of(&[
            ("*.a.test", "adult"),
            ("*.wide.test", "adult"),
            ("moved.test", "adult"),
            ("bet.test", "gambling"),
            ("x.bet.test", "gambling"),
        ]);
        let new = list_of(&[
            ("*.a.test", "adult"),
            ("wide.test", "adult"),
            ("moved.test", "gambling"),
            ("*.bet.test", "gambling"),
            ("chat.test", "social"),
        ]);
        let [old, new] = [&old, &new].map(|bytes| BlocklistRef::parse(bytes).expect("parse"));
        assert_eq!(old.categories(), ["adult", "gambling"]);
        assert_eq!(old.entries_per_category(), [3, 2]);
        // `wide.test` covers less than `*.wide.test`, and `*.bet.test` covers both of the old entries.
        assert_eq!(old.entries_missing_in(&new), [2, 0]);
        assert_eq!(new.categories(), ["adult", "gambling", "social"]);
        assert_eq!(new.entries_per_category(), [2, 2, 1]);
        assert_eq!(new.entries_missing_in(&old), [0, 2, 1]);
        assert_eq!(new.entries_missing_in(&new), [0, 0, 0]);

        let counts = |examples: Vec<Vec<String>>| examples.iter().map(Vec::len).collect::<Vec<_>>();
        assert_eq!(counts(old.examples_missing_in(&new, 10)), [2, 0]);
        assert_eq!(counts(old.examples_missing_in(&new, 1)), [1, 0]);
        assert_eq!(counts(old.examples_missing_in(&new, 0)), [0, 0]);
        let mut added = new.examples_missing_in(&old, 10);
        added[1].sort();
        assert_eq!(
            added,
            [vec![], vec!["*.bet.test", "moved.test"], vec!["chat.test"]]
        );
    }

    #[test]
    fn an_owned_list_answers_like_the_view_it_was_parsed_from() {
        let mut builder = BlocklistBuilder::new();
        builder.add_rule("*.wild.test", "adult").expect("rule");
        builder.add_rule("exact.test", "gaming").expect("rule");
        let bytes = builder.build().expect("build");
        let borrowed = BlocklistRef::parse(&bytes).expect("parse");
        let owned = Blocklist::parse(bytes.clone()).expect("parse");
        assert_eq!(owned.view().categories(), borrowed.categories());
        assert_eq!(owned.view().payload_sha256(), borrowed.payload_sha256());
        for domain in ["a.wild.test", "exact.test", "sub.exact.test", ""] {
            assert_eq!(
                owned.view().lookup_mask(domain),
                borrowed.lookup_mask(domain)
            );
        }

        for length in 0..bytes.len() {
            assert!(Blocklist::parse(bytes[..length].to_vec()).is_err());
        }
        let mut damaged = bytes;
        *damaged.last_mut().expect("byte") ^= 1;
        assert!(matches!(
            Blocklist::parse(damaged),
            Err(BlocklistError::ChecksumMismatch)
        ));
    }
}
