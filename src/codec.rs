//! Strict base64 and ASCII-armor codecs used by age.

use std::io::{self, BufRead, BufReader, BufWriter, Read, Write};

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::STANDARD_NO_PAD,
};
use zeroize::Zeroize as _;

use crate::{
    AgeReadOptions,
    error::{AgeError, Result},
};

/// The age version line.
pub(crate) const VERSION_LINE: &[u8] = b"age-encryption.org/v1\n";

/// The STREAM plaintext chunk size.
pub(crate) const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// The STREAM payload nonce size.
pub(crate) const STREAM_NONCE_SIZE: usize = 16;
/// The STREAM authentication tag size.
pub(crate) const STREAM_TAG_LENGTH: usize = 16;

const ARMOR_LINE_LENGTH: usize = 64;
const ARMOR_BINARY_LINE_LENGTH: usize = 48;
const ARMOR_READ_BUF_CAPACITY: usize = 4096;
const ARMOR_WRITE_BUF_CAPACITY: usize = 64 * 1024;
const ARMOR_MAX_WHITESPACE: usize = 1024;
/// Maximum prefix needed to recognize an armor begin marker, including CRLF.
pub(crate) const ARMOR_PROBE_BYTES: usize = ARMOR_MAX_WHITESPACE * 2 + AgeArmor::BEGIN.len() + 2;

/// Returns the canonical, unpadded age base64 representation.
pub(crate) fn encode_raw(bytes: &[u8]) -> String {
    STANDARD_NO_PAD.encode(bytes)
}

/// Decodes canonical, unpadded age base64.
pub(crate) fn decode_raw(value: &str) -> Result<Vec<u8>> {
    if value.contains('=') {
        return Err(AgeError::InvalidFormat("padded age base64"));
    }
    if value.len() % 4 == 1 {
        return Err(AgeError::InvalidFormat("invalid age base64 length"));
    }
    STANDARD_NO_PAD
        .decode(value)
        .map_err(|_| AgeError::InvalidFormat("invalid age base64"))
}

/// Decodes standard base64, accepting either the padded or unpadded form.
///
/// Padding, when present, must be the canonical trailing padding. This is
/// retained for the SSH wire formats, which are separate from the age header
/// grammar. Header MACs use [`decode_raw`] instead.
#[cfg(feature = "ssh")]
pub(crate) fn decode_standard_or_raw(value: &str) -> Result<Vec<u8>> {
    if value.contains('=') {
        if !value.len().is_multiple_of(4) || !value.ends_with('=') {
            return Err(AgeError::InvalidFormat("invalid padded base64"));
        }
        let first_padding = value.find('=').unwrap_or(value.len());
        if value[first_padding..]
            .bytes()
            .any(|character| character != b'=')
        {
            return Err(AgeError::InvalidFormat("invalid padded base64"));
        }
        let decoded = STANDARD
            .decode(value)
            .map_err(|_| AgeError::InvalidFormat("invalid base64"))?;
        if STANDARD.encode(&decoded) != value {
            return Err(AgeError::InvalidFormat("non-canonical base64"));
        }
        return Ok(decoded);
    }
    decode_raw(value)
}

/// Strict ASCII armor for an age file.
///
/// A unit struct holding no state, so its [`Debug`](std::fmt::Debug) output is
/// the type name. Armor is a set of associated functions rather than a value
/// with settings, so there is no per-instance state a caller could want to see.
#[derive(Debug)]
pub struct AgeArmor;

impl AgeArmor {
    /// The opening armor marker.
    pub const BEGIN: &'static str = "-----BEGIN AGE ENCRYPTED FILE-----";
    /// The closing armor marker.
    pub const END: &'static str = "-----END AGE ENCRYPTED FILE-----";

    /// Encodes binary age data using strict 64-column armor.
    #[must_use]
    pub fn encode(binary: &[u8]) -> String {
        let encoded_len = binary.len().div_ceil(3) * 4;
        let line_count = encoded_len.div_ceil(ARMOR_LINE_LENGTH);
        let capacity = Self::BEGIN.len() + 1 + encoded_len + line_count + Self::END.len() + 1;
        let mut result = String::with_capacity(capacity);
        result.push_str(Self::BEGIN);
        result.push('\n');
        let mut line = [0u8; ARMOR_LINE_LENGTH];
        for chunk in binary.chunks(ARMOR_BINARY_LINE_LENGTH) {
            if let Ok(written) = STANDARD.encode_slice(chunk, &mut line)
                && let Ok(text) = std::str::from_utf8(&line[..written])
            {
                result.push_str(text);
            }
            result.push('\n');
        }
        result.push_str(Self::END);
        result.push('\n');
        result
    }

    /// Decodes age armor with the default limits.
    ///
    /// # Errors
    ///
    /// Returns an [`AgeError`] for malformed framing, line lengths,
    /// whitespace, base64, or configured size-limit violations.
    pub fn decode(armored: impl AsRef<str>) -> Result<Vec<u8>> {
        Self::decode_with_options(armored, AgeReadOptions::default())
    }

    /// Decodes age armor with explicit limits.
    ///
    /// # Errors
    ///
    /// Returns an [`AgeError`] for malformed framing, line lengths,
    /// whitespace, base64, or configured size-limit violations.
    pub fn decode_with_options(
        armored: impl AsRef<str>,
        options: AgeReadOptions,
    ) -> Result<Vec<u8>> {
        let armored = armored.as_ref();
        let options = options.validate()?;
        if armored.len() > maximum_armored_characters(options) {
            return Err(AgeError::LimitExceeded("armored input is too large"));
        }

        let capacity = (armored.len() / 4 * 3)
            .min(maximum_binary_bytes(options))
            .min(1024 * 1024);
        let mut binary = Vec::with_capacity(capacity);
        AgeArmorReader::with_limit(armored.as_bytes(), maximum_binary_bytes(options))
            .read_to_end(&mut binary)?;
        Ok(binary)
    }
}

/// Incrementally decodes a strict ASCII-armored age file.
///
/// Compose this reader with [`crate::AgeDecryptReader`] to decrypt armor without
/// buffering the entire input. Read through EOF to validate the closing marker
/// and trailer. Malformed armor returns an I/O error containing an [`AgeError`].
pub struct AgeArmorReader<R> {
    input: BufReader<R>,
    decoded: [u8; 48],
    pending: std::ops::Range<usize>,
    remaining: usize,
    started: bool,
    done: bool,
    trailer_error: Option<AgeError>,
    failed: bool,
}

impl<R> std::fmt::Debug for AgeArmorReader<R> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgeArmorReader")
            .field("started", &self.started)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<R: Read> AgeArmorReader<R> {
    /// Wraps a source without reading it, using default limits.
    pub fn new(input: R) -> Self {
        Self::with_limit(input, maximum_binary_bytes(AgeReadOptions::default()))
    }

    /// Wraps a source without reading it, bounding the decoded size using `options`.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidFormat`] for invalid options.
    pub fn new_with_options(input: R, options: AgeReadOptions) -> Result<Self> {
        Ok(Self::with_limit(
            input,
            maximum_binary_bytes(options.validate()?),
        ))
    }

    fn with_limit(input: R, remaining: usize) -> Self {
        Self {
            input: BufReader::with_capacity(ARMOR_READ_BUF_CAPACITY, input),
            decoded: [0; 48],
            pending: 0..0,
            remaining,
            started: false,
            done: false,
            trailer_error: None,
            failed: false,
        }
    }

    fn read_begin(&mut self) -> Result<()> {
        let mut leading = 0;
        let mut line = [0; ARMOR_MAX_WHITESPACE + 2];
        loop {
            let raw = read_armor_line(&mut self.input, &mut line)?;
            let text = strip_line_ending(raw);
            if text == AgeArmor::BEGIN.as_bytes() {
                self.started = true;
                return Ok(());
            }
            if !text.iter().copied().all(is_armor_whitespace) {
                return Err(AgeError::InvalidFormat("invalid armor begin marker"));
            }
            leading += text.len() + 1;
            if leading > ARMOR_MAX_WHITESPACE {
                return Err(AgeError::LimitExceeded("too much leading armor whitespace"));
            }
        }
    }

    fn load_line(&mut self) -> Result<()> {
        if !self.started {
            self.read_begin()?;
        }
        let mut line = [0; ARMOR_LINE_LENGTH + 2];
        let text = strip_line_ending(read_armor_line(&mut self.input, &mut line)?);
        if text == AgeArmor::END.as_bytes() {
            self.done = true;
            return verify_trailer(&mut self.input);
        }
        if text.is_empty() || text.len() > ARMOR_LINE_LENGTH {
            return Err(AgeError::InvalidFormat("invalid armor line"));
        }
        // STANDARD requires canonical padding and rejects nonzero trailing bits.
        let count = STANDARD
            .decode_slice(text, &mut self.decoded)
            .map_err(|_| AgeError::InvalidFormat("invalid armor base64"))?;
        self.remaining = self
            .remaining
            .checked_sub(count)
            .ok_or(AgeError::LimitExceeded("armored binary is too large"))?;
        if count < self.decoded.len() {
            let footer = strip_line_ending(read_armor_line(&mut self.input, &mut line)?);
            if footer != AgeArmor::END.as_bytes() {
                return Err(AgeError::InvalidFormat("invalid armor end marker"));
            }
            self.done = true;
            self.trailer_error = verify_trailer(&mut self.input).err();
        }
        self.pending = 0..count;
        Ok(())
    }
}

impl<R: Read> Read for AgeArmorReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(crate::streaming::age_error_into_io(
                AgeError::InvalidFormat("armor reader previously failed"),
            ));
        }

        let mut copied = 0usize;
        while copied < output.len() {
            if self.pending.is_empty() {
                if let Some(error) = self.trailer_error.take() {
                    if copied > 0 {
                        self.trailer_error = Some(error);
                        break;
                    }
                    self.failed = true;
                    return Err(crate::streaming::age_error_into_io(error));
                }
                if self.done {
                    break;
                }
                if let Err(error) = self.load_line() {
                    if copied > 0 {
                        self.trailer_error = Some(error);
                        break;
                    }
                    self.failed = true;
                    return Err(crate::streaming::age_error_into_io(error));
                }
                if self.pending.is_empty() {
                    break;
                }
            }
            let count = (output.len() - copied).min(self.pending.len());
            let start = self.pending.start;
            output[copied..copied + count].copy_from_slice(&self.decoded[start..start + count]);
            self.pending.start += count;
            copied += count;
        }
        Ok(copied)
    }
}

/// Incrementally encodes binary age data into strict 64-column ASCII armor.
///
/// Compose this writer with [`crate::AgeEncryptWriter`] to emit armored output
/// without buffering the entire ciphertext. Call [`AgeArmorWriter::finish`] (or
/// [`AgeArmorWriter::finish_and_get`]) after the final write to flush the
/// trailing base64 line and closing marker.
pub struct AgeArmorWriter<W: Write> {
    output: Option<BufWriter<W>>,
    pending: [u8; ARMOR_BINARY_LINE_LENGTH],
    pending_len: usize,
    started: bool,
    finished: bool,
    failed: bool,
}

impl<W: Write> std::fmt::Debug for AgeArmorWriter<W> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgeArmorWriter")
            .field("pending_len", &self.pending_len)
            .field("started", &self.started)
            .field("finished", &self.finished)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl<W: Write> AgeArmorWriter<W> {
    /// Wraps a destination writer with an internal buffer.
    pub fn new(output: W) -> Self {
        Self {
            output: Some(BufWriter::with_capacity(ARMOR_WRITE_BUF_CAPACITY, output)),
            pending: [0u8; ARMOR_BINARY_LINE_LENGTH],
            pending_len: 0,
            started: false,
            finished: false,
            failed: false,
        }
    }

    /// Returns whether the closing armor marker has been written and flushed.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// Writes any remaining base64 line, emits the closing armor marker, and
    /// flushes the internal buffer.
    ///
    /// This method is idempotent after a successful finish.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::Io`] when writing or flushing fails.
    ///
    /// # Panics
    ///
    /// Panics only if the internal output buffer has already been taken, which
    /// cannot happen through the public API.
    pub fn finish(&mut self) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        if self.failed {
            return Err(AgeError::Io(io::Error::other(
                "armor writer previously failed",
            )));
        }
        let result = (|| -> Result<()> {
            self.write_begin_if_needed()?;
            self.flush_pending()?;
            let output = self
                .output
                .as_mut()
                .expect("armor writer output is present");
            output
                .write_all(AgeArmor::END.as_bytes())
                .map_err(AgeError::from)?;
            output.write_all(b"\n").map_err(AgeError::from)?;
            output.flush().map_err(AgeError::from)?;
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
            return result;
        }
        self.finished = true;
        Ok(())
    }

    /// Finishes armor output and returns the underlying writer.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::Io`] when finishing or unwrapping the buffer fails.
    ///
    /// # Panics
    ///
    /// Panics only if the internal output buffer has already been taken, which
    /// cannot happen through the public API.
    pub fn finish_and_get(mut self) -> Result<W> {
        self.finish()?;
        let buffered = self.output.take().expect("armor writer output is present");
        buffered
            .into_inner()
            .map_err(|error| AgeError::Io(error.into_error()))
    }

    fn write_begin_if_needed(&mut self) -> Result<()> {
        if !self.started {
            let output = self
                .output
                .as_mut()
                .expect("armor writer output is present");
            output
                .write_all(AgeArmor::BEGIN.as_bytes())
                .map_err(AgeError::from)?;
            output.write_all(b"\n").map_err(AgeError::from)?;
            self.started = true;
        }
        Ok(())
    }

    fn flush_pending(&mut self) -> Result<()> {
        if self.pending_len == 0 {
            return Ok(());
        }
        let mut line = [0u8; ARMOR_LINE_LENGTH + 1];
        let written = STANDARD
            .encode_slice(&self.pending[..self.pending_len], &mut line)
            .expect("up to 48 binary bytes always fit in 64 base64 bytes");
        line[written] = b'\n';
        let output = self
            .output
            .as_mut()
            .expect("armor writer output is present");
        let write_result = output.write_all(&line[..=written]).map_err(AgeError::from);
        self.pending[..self.pending_len].zeroize();
        self.pending_len = 0;
        write_result
    }
}

impl<W: Write> Write for AgeArmorWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("armor writer previously failed"));
        }
        if self.finished {
            return Err(io::Error::other("armor writer is closed"));
        }
        if let Err(error) = self.write_begin_if_needed() {
            self.failed = true;
            return Err(crate::streaming::age_error_into_io(error));
        }

        let mut offset = 0usize;
        while offset < bytes.len() {
            if self.pending_len == 0 && bytes.len() - offset >= ARMOR_BINARY_LINE_LENGTH {
                let mut line = [0u8; ARMOR_LINE_LENGTH + 1];
                let output = self
                    .output
                    .as_mut()
                    .expect("armor writer output is present");
                while bytes.len() - offset >= ARMOR_BINARY_LINE_LENGTH {
                    let chunk = &bytes[offset..offset + ARMOR_BINARY_LINE_LENGTH];
                    let written = STANDARD
                        .encode_slice(chunk, &mut line)
                        .expect("48 binary bytes always fit in 64 base64 bytes");
                    line[written] = b'\n';
                    if let Err(error) = output.write_all(&line[..=written]) {
                        self.failed = true;
                        return Err(error);
                    }
                    offset += ARMOR_BINARY_LINE_LENGTH;
                }
                continue;
            }
            let available = ARMOR_BINARY_LINE_LENGTH - self.pending_len;
            let copied = available.min(bytes.len() - offset);
            self.pending[self.pending_len..self.pending_len + copied]
                .copy_from_slice(&bytes[offset..offset + copied]);
            self.pending_len += copied;
            offset += copied;
            if self.pending_len == ARMOR_BINARY_LINE_LENGTH
                && let Err(error) = self.flush_pending()
            {
                self.failed = true;
                return Err(crate::streaming::age_error_into_io(error));
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("armor writer previously failed"));
        }
        self.output
            .as_mut()
            .expect("armor writer output is present")
            .flush()
            .inspect_err(|_| {
                self.failed = true;
            })
    }
}

impl<W: Write> Drop for AgeArmorWriter<W> {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

fn read_armor_line<'a>(input: &mut impl BufRead, line: &'a mut [u8]) -> Result<&'a [u8]> {
    let mut written = 0;
    while written < line.len() {
        let data = match input.fill_buf() {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if data.is_empty() {
            if written == 0 {
                return Err(AgeError::InvalidFormat("unexpected end of armor"));
            }
            return Ok(&line[..written]);
        }
        let data = &data[..data.len().min(line.len() - written)];
        let newline = data.iter().position(|byte| *byte == b'\n');
        let count = newline.map_or(data.len(), |index| index + 1);
        line[written..written + count].copy_from_slice(&data[..count]);
        input.consume(count);
        written += count;
        if newline.is_some() {
            return Ok(&line[..written]);
        }
    }
    Err(AgeError::InvalidFormat("armor line is too long"))
}

fn strip_line_ending(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

fn verify_trailer(input: &mut impl BufRead) -> Result<()> {
    let mut remaining = ARMOR_MAX_WHITESPACE;
    while remaining > 0 {
        let data = match input.fill_buf() {
            Ok(data) => data,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        if data.is_empty() {
            return Ok(());
        }
        let count = data.len().min(remaining);
        if !data[..count].iter().copied().all(is_armor_whitespace) {
            return Err(AgeError::InvalidFormat("trailing data after armor"));
        }
        input.consume(count);
        remaining -= count;
    }
    Err(AgeError::LimitExceeded(
        "too much trailing armor whitespace",
    ))
}

fn is_armor_whitespace(byte: u8) -> bool {
    byte == b' ' || (b'\t'..=b'\r').contains(&byte)
}

/// Returns whether bytes begin an age armor block, allowing the same bounded
/// leading whitespace as the Go armor reader.
pub(crate) fn starts_with_begin_marker(bytes: &[u8]) -> bool {
    let begin = AgeArmor::BEGIN.as_bytes();
    let mut offset = 0usize;
    let mut removed = 0usize;
    let scan_limit = ARMOR_PROBE_BYTES;
    while offset < bytes.len() && offset < scan_limit {
        let Some(relative_end) = bytes[offset..bytes.len().min(scan_limit)]
            .iter()
            .position(|byte| *byte == b'\n')
        else {
            let mut line_end = bytes.len();
            if line_end > offset && bytes[line_end - 1] == b'\r' {
                line_end -= 1;
            }
            return bytes.get(offset..line_end) == Some(begin);
        };
        let end = offset.saturating_add(relative_end);
        let mut line_end = end;
        if line_end > offset && bytes[line_end - 1] == b'\r' {
            line_end -= 1;
        }
        let line = bytes.get(offset..line_end).unwrap_or_default();
        if line == begin {
            return true;
        }
        if !line.iter().copied().all(is_armor_whitespace) {
            return false;
        }
        removed = removed
            .checked_add(line.len())
            .and_then(|value| value.checked_add(1))
            .unwrap_or(usize::MAX);
        if removed > ARMOR_MAX_WHITESPACE {
            return false;
        }
        offset = end.saturating_add(1);
    }
    false
}

/// Computes the largest binary age file permitted by the configured limits.
pub(crate) fn maximum_binary_bytes(options: AgeReadOptions) -> usize {
    if options.max_payload_bytes == usize::MAX {
        return usize::MAX;
    }

    let payload = options.max_payload_bytes;
    let chunks = if payload == 0 {
        1usize
    } else {
        payload / STREAM_CHUNK_SIZE + usize::from(!payload.is_multiple_of(STREAM_CHUNK_SIZE))
    };
    let stream_size = STREAM_NONCE_SIZE
        .checked_add(payload)
        .and_then(|value| {
            chunks
                .checked_mul(STREAM_TAG_LENGTH)
                .and_then(|tags| value.checked_add(tags))
        })
        .unwrap_or(usize::MAX);
    options.max_header_bytes.saturating_add(stream_size)
}

/// Computes the maximum accepted armor character count.
///
/// The calculation includes the complete binary STREAM bound, armor framing,
/// bounded leading and trailing whitespace, and the possible extra carriage
/// return in CRLF line endings.
#[must_use]
pub fn maximum_armored_characters(options: AgeReadOptions) -> usize {
    let binary = maximum_binary_bytes(options);
    if binary == usize::MAX {
        return usize::MAX;
    }

    let binary = binary as u128;
    let encoded = (binary.saturating_add(2) / 3).saturating_mul(4);
    let lines = encoded.saturating_add(ARMOR_LINE_LENGTH as u128 - 1) / ARMOR_LINE_LENGTH as u128;
    let framing = AgeArmor::BEGIN.len() as u128
        + AgeArmor::END.len() as u128
        + 2 // LF after each marker.
        + 2 // CR in CRLF marker endings.
        + 2 * lines // LF and CR in body line endings.
        + 4 * ARMOR_MAX_WHITESPACE as u128; // bounded surrounding whitespace.
    let total = encoded.saturating_add(framing);
    usize::try_from(total).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use super::{AgeArmor, starts_with_begin_marker};

    #[test]
    fn armor_round_trips() {
        let binary = b"age-encryption.org/v1\nsome binary\0data";
        let armored = AgeArmor::encode(binary);
        assert_eq!(AgeArmor::decode(&armored).expect("decode"), binary);
    }

    #[test]
    fn armor_accepts_empty_body_and_bounded_surrounding_whitespace() {
        let armored = format!(" \t\r\n{}\r\n{}\r\n \t", AgeArmor::BEGIN, AgeArmor::END);
        assert_eq!(
            AgeArmor::decode(&armored).expect("decode"),
            Vec::<u8>::new()
        );
    }

    #[test]
    fn armor_accepts_crlf_and_full_final_lines() {
        let binary = vec![0x5a; 48];
        let armored = AgeArmor::encode(&binary).replace('\n', "\r\n");
        assert_eq!(AgeArmor::decode(&armored).expect("decode"), binary);
    }

    #[test]
    fn armor_whitespace_is_bounded_at_1024_bytes() {
        let leading = format!("{}\n{}\n", " ".repeat(1023), AgeArmor::BEGIN);
        let armored = format!("{leading}{}\n", AgeArmor::END);
        assert!(AgeArmor::decode(&armored).is_ok());

        let too_much = format!("{}\n{}\n", " ".repeat(1024), AgeArmor::BEGIN);
        let armored = format!("{too_much}{}\n", AgeArmor::END);
        assert!(AgeArmor::decode(&armored).is_err());
    }

    #[test]
    fn armor_requires_canonical_padded_base64() {
        let unpadded = format!("{}\nYQ\n{}\n", AgeArmor::BEGIN, AgeArmor::END);
        assert!(AgeArmor::decode(&unpadded).is_err());
        let noncanonical = format!("{}\nYR==\n{}\n", AgeArmor::BEGIN, AgeArmor::END);
        assert!(AgeArmor::decode(&noncanonical).is_err());
        assert_eq!(STANDARD.decode("YQ==").expect("base64"), b"a");
    }

    #[test]
    fn armor_counts_crlf_bytes_in_trailing_whitespace() {
        let accepted = format!(
            "{}\r\n{}\r\n{}\r\n",
            AgeArmor::BEGIN,
            AgeArmor::END,
            " ".repeat(1021)
        );
        assert!(AgeArmor::decode(&accepted).is_ok());
        let rejected = format!(
            "{}\r\n{}\r\n{}\r\n",
            AgeArmor::BEGIN,
            AgeArmor::END,
            " ".repeat(1022)
        );
        assert!(AgeArmor::decode(&rejected).is_err());
    }

    #[test]
    fn auto_detection_accepts_bounded_leading_whitespace() {
        let armored = format!(" \n{}\n", AgeArmor::BEGIN);
        assert!(starts_with_begin_marker(armored.as_bytes()));
    }

    #[test]
    fn rejects_trailing_data() {
        let armored = format!("{}junk", AgeArmor::encode(b"payload"));
        assert!(AgeArmor::decode(&armored).is_err());
    }
}
