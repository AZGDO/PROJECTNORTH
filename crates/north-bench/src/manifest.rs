//! Benchmark manifest matching the record documented in `docs/performance.md`.
//!
//! The documented manifest is a flat TOML table with a fixed field set. This
//! module models it as a plain struct, serializes it by hand, and (with the
//! `std` feature) parses the same subset back. Hand-rolling the codec keeps
//! the crate dependency-free (AGENTS.md section 5); the format is a strict
//! subset of TOML: `key = "string"` or `key = integer` lines, comments, and
//! blank lines.
//!
//! # Schema
//!
//! ```toml
//! benchmark_id = "north-perf-obj-open-close"
//! commit = ""
//! windows_build = ""
//! north_build = ""
//! host_cpu = ""
//! host_kernel_or_os = ""
//! qemu_version = ""
//! vcpu_count = 0
//! memory_mib = 0
//! numa = ""
//! storage_backend = ""
//! mitigations = ""
//! iterations = 0
//! warmup_iterations = 0
//! clock_source = ""
//! raw_output_hash = ""
//! ```
//!
//! Fields are emitted in exactly that order. Empty strings and zeros are
//! written as-is because `0` and `""` are meaningful "not recorded" values in
//! the documented schema; a manifest is evidence only when they are filled.

/// Text fields of the manifest, in documented order.
pub const TEXT_FIELDS: [&str; 12] = [
    "benchmark_id",
    "commit",
    "windows_build",
    "north_build",
    "host_cpu",
    "host_kernel_or_os",
    "qemu_version",
    "numa",
    "storage_backend",
    "mitigations",
    "clock_source",
    "raw_output_hash",
];

/// Integer fields of the manifest, in documented order.
pub const INTEGER_FIELDS: [&str; 4] = [
    "vcpu_count",
    "memory_mib",
    "iterations",
    "warmup_iterations",
];

/// One benchmark run's environment and configuration record.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BenchmarkManifest {
    pub benchmark_id: ManifestText,
    pub commit: ManifestText,
    pub windows_build: ManifestText,
    pub north_build: ManifestText,
    pub host_cpu: ManifestText,
    pub host_kernel_or_os: ManifestText,
    pub qemu_version: ManifestText,
    pub vcpu_count: u32,
    pub memory_mib: u64,
    pub numa: ManifestText,
    pub storage_backend: ManifestText,
    pub mitigations: ManifestText,
    pub iterations: u32,
    pub warmup_iterations: u32,
    pub clock_source: ManifestText,
    pub raw_output_hash: ManifestText,
}

/// Bounded UTF-8 text field. The limit keeps the manifest copyable and
/// stack-allocatable in kernel code.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ManifestText {
    bytes: [u8; TEXT_CAPACITY],
    len: usize,
}

/// Maximum byte length of one manifest text field.
pub const TEXT_CAPACITY: usize = 256;

impl ManifestText {
    pub const EMPTY: Self = Self {
        bytes: [0; TEXT_CAPACITY],
        len: 0,
    };

    /// Stores `value`, or returns `None` when it is longer than
    /// [`TEXT_CAPACITY`] bytes.
    #[must_use]
    pub fn new(value: &str) -> Option<Self> {
        if value.len() > TEXT_CAPACITY {
            return None;
        }
        let mut text = Self::EMPTY;
        text.bytes[..value.len()].copy_from_slice(value.as_bytes());
        text.len = value.len();
        Some(text)
    }

    /// Stored text, or `Err` when the field was too long.
    pub fn set(&mut self, value: &str) -> Result<(), ManifestError> {
        match Self::new(value) {
            Some(text) => {
                *self = text;
                Ok(())
            }
            None => Err(ManifestError::TextTooLong),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        // Only ever filled from valid UTF-8 via `new`.
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Default for ManifestText {
    fn default() -> Self {
        Self::EMPTY
    }
}

impl core::fmt::Debug for ManifestText {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_tuple("ManifestText")
            .field(&self.as_str())
            .finish()
    }
}

/// Manifest codec error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestError {
    /// A text field exceeds [`TEXT_CAPACITY`].
    TextTooLong,
    /// The output buffer is too small for the serialized manifest.
    BufferTooSmall,
    /// A line is not `key = value`.
    MalformedLine,
    /// An unknown key appears in the input.
    UnknownKey,
    /// A documented key is missing from the input.
    MissingKey,
    /// A key is repeated.
    DuplicateKey,
    /// A text value is not a valid quoted string.
    InvalidString,
    /// A text value contains a character the writer cannot escape.
    UnsupportedCharacter,
    /// An integer value does not parse as a non-negative integer.
    InvalidInteger,
    /// An integer does not fit its field.
    IntegerOutOfRange,
}

/// Escapes a TOML basic string body into `out`, or fails on characters that
/// are not valid UTF-8 and not explicitly escaped.
fn escape_into(text: &str, out: &mut [u8], used: &mut usize) -> Result<(), ManifestError> {
    for character in text.chars() {
        let piece: [u8; 8] = match character {
            '\\' => *b"\\\\\0\0\0\0\0\0",
            '"' => *b"\\\"\0\0\0\0\0\0",
            '\n' => *b"\\n\0\0\0\0\0\0",
            '\t' => *b"\\t\0\0\0\0\0\0",
            '\r' => *b"\\r\0\0\0\0\0\0",
            control if control.is_control() => return Err(ManifestError::UnsupportedCharacter),
            printable => {
                let mut buffer = [0u8; 4];
                let encoded = printable.encode_utf8(&mut buffer).as_bytes();
                let mut piece = [0u8; 8];
                piece[..encoded.len()].copy_from_slice(encoded);
                piece
            }
        };
        let length = piece
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(piece.len());
        if *used + length > out.len() {
            return Err(ManifestError::BufferTooSmall);
        }
        out[*used..*used + length].copy_from_slice(&piece[..length]);
        *used += length;
    }
    Ok(())
}

/// Writes `key = "value"\n` into `out`, returning the new length.
fn write_text_pair(
    key: &str,
    value: &str,
    out: &mut [u8],
    used: &mut usize,
) -> Result<(), ManifestError> {
    let space = out.len().saturating_sub(*used);
    let key_and_prefix = key.len() + 4; // ` = "`
    if space < key_and_prefix + 2 {
        return Err(ManifestError::BufferTooSmall);
    }
    out[*used..*used + key.len()].copy_from_slice(key.as_bytes());
    *used += key.len();
    out[*used..*used + 4].copy_from_slice(b" = \"");
    *used += 4;
    escape_into(value, out, used)?;
    if *used + 2 > out.len() {
        return Err(ManifestError::BufferTooSmall);
    }
    out[*used..*used + 2].copy_from_slice(b"\"\n");
    *used += 2;
    Ok(())
}

/// Writes `key = 1234\n` into `out`, returning the new length.
fn write_integer_pair(
    key: &str,
    mut value: u64,
    out: &mut [u8],
    used: &mut usize,
) -> Result<(), ManifestError> {
    let mut digits = [0u8; 20];
    let mut count = 0;
    loop {
        digits[count] = b'0' + (value % 10) as u8;
        count += 1;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    let length = key.len() + 3 + count + 1;
    if out.len().saturating_sub(*used) < length {
        return Err(ManifestError::BufferTooSmall);
    }
    out[*used..*used + key.len()].copy_from_slice(key.as_bytes());
    *used += key.len();
    out[*used..*used + 3].copy_from_slice(b" = ");
    *used += 3;
    for index in (0..count).rev() {
        out[*used] = digits[index];
        *used += 1;
    }
    out[*used] = b'\n';
    *used += 1;
    Ok(())
}

impl BenchmarkManifest {
    /// Longest serialized manifest: every field at its maximum.
    pub const MAX_ENCODED_LEN: usize = 12 * (TEXT_CAPACITY * 2 + 40) + 4 * 32;

    /// Serializes the manifest as TOML into `out`, returning the used prefix.
    ///
    /// # Errors
    ///
    /// [`ManifestError::BufferTooSmall`] when `out` cannot hold the encoding,
    /// or [`ManifestError::UnsupportedCharacter`] for a control character the
    /// writer does not escape.
    pub fn encode_into<'a>(&self, out: &'a mut [u8]) -> Result<&'a str, ManifestError> {
        let mut used = 0;
        for (key, value) in self.text_fields() {
            write_text_pair(key, value.as_str(), out, &mut used)?;
        }
        for (key, value) in self.integer_fields() {
            write_integer_pair(key, value, out, &mut used)?;
        }
        core::str::from_utf8(&out[..used]).map_err(|_| ManifestError::MalformedLine)
    }

    /// Documented text fields in output order.
    #[must_use]
    pub fn text_fields(&self) -> [(&'static str, ManifestText); 12] {
        [
            ("benchmark_id", self.benchmark_id),
            ("commit", self.commit),
            ("windows_build", self.windows_build),
            ("north_build", self.north_build),
            ("host_cpu", self.host_cpu),
            ("host_kernel_or_os", self.host_kernel_or_os),
            ("qemu_version", self.qemu_version),
            ("numa", self.numa),
            ("storage_backend", self.storage_backend),
            ("mitigations", self.mitigations),
            ("clock_source", self.clock_source),
            ("raw_output_hash", self.raw_output_hash),
        ]
    }

    /// Documented integer fields in output order.
    #[must_use]
    pub fn integer_fields(&self) -> [(&'static str, u64); 4] {
        [
            ("vcpu_count", self.vcpu_count as u64),
            ("memory_mib", self.memory_mib),
            ("iterations", self.iterations as u64),
            ("warmup_iterations", self.warmup_iterations as u64),
        ]
    }

    /// Whether the manifest records every field a claimable run needs: a
    /// non-empty benchmark id, commit, both builds, clock source, and raw
    /// output hash, plus nonzero iterations and warmup.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        !self.benchmark_id.is_empty()
            && !self.commit.is_empty()
            && !self.windows_build.is_empty()
            && !self.north_build.is_empty()
            && !self.clock_source.is_empty()
            && !self.raw_output_hash.is_empty()
            && self.iterations > 0
            && self.warmup_iterations > 0
    }

    /// Parses a manifest previously written by [`BenchmarkManifest::encode_into`].
    ///
    /// Unknown keys, duplicate keys, and missing documented keys are errors, so
    /// a schema change cannot silently pass.
    ///
    /// # Errors
    ///
    /// See [`ManifestError`].
    pub fn decode(input: &str) -> Result<Self, ManifestError> {
        let mut seen = [false; 16];
        let mut values = [ManifestText::EMPTY; 12];
        let mut integers = [0u64; 4];

        for raw_line in input.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (key, value) = line.split_once('=').ok_or(ManifestError::MalformedLine)?;
            let key = key.trim();
            let value = value.trim();
            let index = TEXT_FIELDS
                .iter()
                .position(|&field| field == key)
                .map(|index| (index, false))
                .or_else(|| {
                    INTEGER_FIELDS
                        .iter()
                        .position(|&field| field == key)
                        .map(|index| (index, true))
                })
                .ok_or(ManifestError::UnknownKey)?;
            let (index, integer) = index;
            let slot = index + if integer { 12 } else { 0 };
            if seen[slot] {
                return Err(ManifestError::DuplicateKey);
            }
            seen[slot] = true;
            if integer {
                integers[index] = parse_integer(value)?;
            } else {
                values[index] = parse_string(value)?;
            }
        }
        if seen.iter().any(|&present| !present) {
            return Err(ManifestError::MissingKey);
        }

        Ok(Self {
            benchmark_id: values[0],
            commit: values[1],
            windows_build: values[2],
            north_build: values[3],
            host_cpu: values[4],
            host_kernel_or_os: values[5],
            qemu_version: values[6],
            vcpu_count: u32::try_from(integers[0]).map_err(|_| ManifestError::IntegerOutOfRange)?,
            memory_mib: integers[1],
            numa: values[7],
            storage_backend: values[8],
            mitigations: values[9],
            iterations: u32::try_from(integers[2]).map_err(|_| ManifestError::IntegerOutOfRange)?,
            warmup_iterations: u32::try_from(integers[3])
                .map_err(|_| ManifestError::IntegerOutOfRange)?,
            clock_source: values[10],
            raw_output_hash: values[11],
        })
    }
}

/// Parses a TOML basic string written by the encoder.
fn parse_string(value: &str) -> Result<ManifestText, ManifestError> {
    let bytes = value.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'"' || bytes[bytes.len() - 1] != b'"' {
        return Err(ManifestError::InvalidString);
    }
    let mut decoded = [0u8; TEXT_CAPACITY];
    let mut used = 0;
    let mut index = 1;
    while index + 1 < bytes.len() {
        let byte = bytes[index];
        if byte == b'\\' {
            index += 1;
            let escaped = match bytes.get(index) {
                Some(b'\\') => b'\\',
                Some(b'"') => b'"',
                Some(b'n') => b'\n',
                Some(b't') => b'\t',
                Some(b'r') => b'\r',
                _ => return Err(ManifestError::InvalidString),
            };
            if used >= TEXT_CAPACITY {
                return Err(ManifestError::TextTooLong);
            }
            decoded[used] = escaped;
            used += 1;
        } else {
            if used >= TEXT_CAPACITY {
                return Err(ManifestError::TextTooLong);
            }
            decoded[used] = byte;
            used += 1;
        }
        index += 1;
    }
    let text = core::str::from_utf8(&decoded[..used]).map_err(|_| ManifestError::InvalidString)?;
    ManifestText::new(text).ok_or(ManifestError::TextTooLong)
}

/// Parses a non-negative decimal integer.
fn parse_integer(value: &str) -> Result<u64, ManifestError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ManifestError::InvalidInteger);
    }
    let mut result: u64 = 0;
    for byte in value.bytes() {
        result = result
            .checked_mul(10)
            .and_then(|value| value.checked_add((byte - b'0') as u64))
            .ok_or(ManifestError::IntegerOutOfRange)?;
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use std::format;
    use std::string::String;

    fn text(value: &str) -> ManifestText {
        ManifestText::new(value).expect("short text")
    }

    fn sample_manifest() -> BenchmarkManifest {
        BenchmarkManifest {
            benchmark_id: text("north-perf-obj-open-close"),
            commit: text("0123456789abcdef0123456789abcdef01234567"),
            windows_build: text("26100.1"),
            north_build: text("0.1.0-deadbeef"),
            host_cpu: text("AMD Ryzen 9 7950X"),
            host_kernel_or_os: text("Windows 11 24H2"),
            qemu_version: text("9.2.0"),
            vcpu_count: 4,
            memory_mib: 8192,
            numa: text("single-node"),
            storage_backend: text("ram-backed"),
            mitigations: text("target-default"),
            iterations: 30,
            warmup_iterations: 5,
            clock_source: text("qpc-100ns"),
            raw_output_hash: text(
                "sha256:0000000000000000000000000000000000000000000000000000000000000000",
            ),
        }
    }

    #[test]
    fn serialization_matches_documented_schema() {
        let manifest = sample_manifest();
        let mut buffer = [0u8; BenchmarkManifest::MAX_ENCODED_LEN];
        let encoded = manifest.encode_into(&mut buffer).expect("encodes");
        let expected = "\
benchmark_id = \"north-perf-obj-open-close\"
commit = \"0123456789abcdef0123456789abcdef01234567\"
windows_build = \"26100.1\"
north_build = \"0.1.0-deadbeef\"
host_cpu = \"AMD Ryzen 9 7950X\"
host_kernel_or_os = \"Windows 11 24H2\"
qemu_version = \"9.2.0\"
numa = \"single-node\"
storage_backend = \"ram-backed\"
mitigations = \"target-default\"
clock_source = \"qpc-100ns\"
raw_output_hash = \"sha256:0000000000000000000000000000000000000000000000000000000000000000\"
vcpu_count = 4
memory_mib = 8192
iterations = 30
warmup_iterations = 5
";
        assert_eq!(encoded, expected);
    }

    #[test]
    fn round_trip_preserves_every_field() {
        let manifest = sample_manifest();
        let mut buffer = [0u8; BenchmarkManifest::MAX_ENCODED_LEN];
        let encoded = manifest.encode_into(&mut buffer).expect("encodes");
        let decoded = BenchmarkManifest::decode(encoded).expect("decodes");
        assert_eq!(decoded, manifest);
        assert_eq!(
            decoded.benchmark_id.as_str(),
            manifest.benchmark_id.as_str()
        );
        assert_eq!(
            decoded.raw_output_hash.as_str(),
            manifest.raw_output_hash.as_str()
        );
    }

    #[test]
    fn empty_manifest_round_trips_like_the_documented_template() {
        let manifest = BenchmarkManifest::default();
        let mut buffer = [0u8; BenchmarkManifest::MAX_ENCODED_LEN];
        let encoded = manifest.encode_into(&mut buffer).expect("encodes");
        assert!(encoded.contains("benchmark_id = \"\"\n"));
        assert!(encoded.contains("vcpu_count = 0\n"));
        assert_eq!(BenchmarkManifest::decode(encoded), Ok(manifest));
        assert!(!manifest.is_complete());
    }

    #[test]
    fn string_escapes_round_trip() {
        let mut manifest = BenchmarkManifest::default();
        manifest
            .host_cpu
            .set("quote \" backslash \\ tab \t")
            .expect("fits");
        let mut buffer = [0u8; BenchmarkManifest::MAX_ENCODED_LEN];
        let encoded = manifest.encode_into(&mut buffer).expect("encodes");
        assert!(encoded.contains("host_cpu = \"quote \\\" backslash \\\\ tab \\t\"\n"));
        assert_eq!(BenchmarkManifest::decode(encoded), Ok(manifest));
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let manifest = sample_manifest();
        let mut buffer = [0u8; BenchmarkManifest::MAX_ENCODED_LEN];
        let encoded = manifest.encode_into(&mut buffer).expect("encodes");
        let commented = encoded
            .lines()
            .map(|line| format!("# comment\n\n{line}\n"))
            .collect::<String>();
        assert_eq!(BenchmarkManifest::decode(&commented), Ok(manifest));
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let manifest = sample_manifest();
        let mut buffer = [0u8; BenchmarkManifest::MAX_ENCODED_LEN];
        let encoded = manifest.encode_into(&mut buffer).expect("encodes");
        assert_eq!(
            BenchmarkManifest::decode(&encoded.replace("iterations = 30\n", "")),
            Err(ManifestError::MissingKey)
        );
        assert_eq!(
            BenchmarkManifest::decode(&format!("{encoded}iterations = 1\n")),
            Err(ManifestError::DuplicateKey)
        );
        assert_eq!(
            BenchmarkManifest::decode(&format!("{encoded}unknown = 1\n")),
            Err(ManifestError::UnknownKey)
        );
        assert_eq!(
            BenchmarkManifest::decode(&encoded.replace("vcpu_count = 4", "vcpu_count = -4")),
            Err(ManifestError::InvalidInteger)
        );
        assert_eq!(
            BenchmarkManifest::decode(
                &encoded.replace("vcpu_count = 4", "vcpu_count = 4294967296")
            ),
            Err(ManifestError::IntegerOutOfRange)
        );
        assert_eq!(
            BenchmarkManifest::decode(
                &encoded.replace("commit = \"", "commit = \"unterminated\n#")
            ),
            Err(ManifestError::InvalidString)
        );
        assert_eq!(
            BenchmarkManifest::decode("not a key value pair\n"),
            Err(ManifestError::MalformedLine)
        );
        assert_eq!(
            BenchmarkManifest::decode("benchmark_id =\n"),
            Err(ManifestError::InvalidString)
        );
    }

    #[test]
    fn small_buffer_is_rejected() {
        let manifest = sample_manifest();
        let mut buffer = [0u8; 16];
        assert_eq!(
            manifest.encode_into(&mut buffer),
            Err(ManifestError::BufferTooSmall)
        );
    }

    #[test]
    fn text_capacity_is_enforced() {
        assert!(ManifestText::new(&"a".repeat(TEXT_CAPACITY)).is_some());
        assert!(ManifestText::new(&"a".repeat(TEXT_CAPACITY + 1)).is_none());
        let mut field = ManifestText::EMPTY;
        assert_eq!(
            field.set(&"b".repeat(TEXT_CAPACITY + 1)),
            Err(ManifestError::TextTooLong)
        );
    }

    #[test]
    fn completeness_requires_claimable_fields() {
        let mut manifest = sample_manifest();
        assert!(manifest.is_complete());
        manifest.iterations = 0;
        assert!(!manifest.is_complete());
        manifest.iterations = 30;
        manifest.raw_output_hash = ManifestText::EMPTY;
        assert!(!manifest.is_complete());
    }
}
