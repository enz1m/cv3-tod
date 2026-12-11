//! What the host remembers about the sensor between sessions: the chip it trusts and the
//! templates it created.
//!
//! ```text
//! cv3-host-state 1
//! device <64 lowercase hex: SHA-256 of the sensor's P-256 public key>
//! owned <8 lowercase hex: a template handle this host committed>
//! owned …
//! ```
//!
//! **Device pinning.** The `0x23` reply carries the sensor's P-256 public key, and the session key
//! is derived from an ECDH with it. The key is the same on every handshake (measured), so it names
//! the chip. Once pinned, a device that presents another key is refused before any match: it
//! cannot be the chip whose templates the host enrolled, and a device that replays the pinned
//! public key cannot derive the session key without the chip's private key, so it cannot produce a
//! reply that decrypts. This is trust on first use: the pin is taken at the first enrolment (or,
//! for prints enrolled before this record existed, at their first successful match).
//!
//! **Ownership.** The sensor's store is shared with other operating systems (Windows Hello uses the
//! same chip), and it cannot be listed (the enumeration is refused). The host therefore records the
//! handle of every template it commits and deletes or clears only those.
//!
//! The format is line oriented and strict: [`HostState::parse`] accepts exactly what
//! [`HostState::render`] writes and refuses anything else instead of guessing. It is pure and
//! total, so a damaged file is an error, never a panic.

use std::collections::BTreeSet;
use std::fmt;

/// The first line of every record.
pub const HEADER: &str = "cv3-host-state 1";
/// The most handles a record may list. A real store holds a few dozen templates at most.
pub const MAX_OWNED: usize = 1024;
/// The largest record [`HostState::parse`] reads.
pub const MAX_RECORD_LEN: usize = 64 * 1024;

/// The host's record of the sensor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostState {
    /// SHA-256 of the pinned sensor public key, once pinned.
    pub device: Option<[u8; 32]>,
    /// Template handles this host committed and has not deleted.
    pub owned: BTreeSet<u32>,
}

/// What a device key check concluded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceCheck {
    /// No key is pinned yet.
    Unpinned,
    /// The presented key is the pinned one.
    Pinned,
    /// The presented key is not the pinned one.
    Mismatch,
}

/// Why a record could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateError {
    /// The record is larger than [`MAX_RECORD_LEN`].
    TooLarge(usize),
    /// The record is not UTF-8.
    NotText,
    /// The first line is not [`HEADER`].
    BadHeader,
    /// A line is not one this format writes.
    BadLine(usize),
    /// The device line appears twice.
    DuplicateDevice(usize),
    /// A handle appears twice.
    DuplicateHandle(usize),
    /// More than [`MAX_OWNED`] handles.
    TooManyHandles,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge(len) => {
                write!(
                    f,
                    "the host state is {len} bytes, more than {MAX_RECORD_LEN}"
                )
            }
            Self::NotText => f.write_str("the host state is not text"),
            Self::BadHeader => write!(f, "the host state does not start with {HEADER:?}"),
            Self::BadLine(line) => write!(f, "line {line} of the host state is not recognised"),
            Self::DuplicateDevice(line) => {
                write!(f, "line {line} of the host state pins a second device")
            }
            Self::DuplicateHandle(line) => {
                write!(f, "line {line} of the host state repeats a handle")
            }
            Self::TooManyHandles => {
                write!(f, "the host state lists more than {MAX_OWNED} handles")
            }
        }
    }
}

impl std::error::Error for StateError {}

impl HostState {
    /// Reads a record. Strict: anything [`Self::render`] would not write is an error.
    pub fn parse(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() > MAX_RECORD_LEN {
            return Err(StateError::TooLarge(bytes.len()));
        }
        let text = std::str::from_utf8(bytes).map_err(|_| StateError::NotText)?;
        let mut lines = text.split_terminator('\n');
        if lines.next() != Some(HEADER) {
            return Err(StateError::BadHeader);
        }
        let mut state = Self::default();
        for (index, line) in lines.enumerate() {
            let number = index + 2;
            if let Some(hex) = line.strip_prefix("device ") {
                let digest = parse_hex::<32>(hex).ok_or(StateError::BadLine(number))?;
                if state.device.replace(digest).is_some() {
                    return Err(StateError::DuplicateDevice(number));
                }
            } else if let Some(hex) = line.strip_prefix("owned ") {
                let bytes = parse_hex::<4>(hex).ok_or(StateError::BadLine(number))?;
                if !state.owned.insert(u32::from_be_bytes(bytes)) {
                    return Err(StateError::DuplicateHandle(number));
                }
                if state.owned.len() > MAX_OWNED {
                    return Err(StateError::TooManyHandles);
                }
            } else {
                return Err(StateError::BadLine(number));
            }
        }
        Ok(state)
    }

    /// Writes the record in the one form [`Self::parse`] accepts.
    pub fn render(&self) -> String {
        let mut text = String::from(HEADER);
        text.push('\n');
        if let Some(device) = &self.device {
            text.push_str("device ");
            push_hex(&mut text, device);
            text.push('\n');
        }
        for handle in &self.owned {
            text.push_str("owned ");
            push_hex(&mut text, &handle.to_be_bytes());
            text.push('\n');
        }
        text
    }

    /// Compares a presented key digest with the pin.
    pub fn check_device(&self, digest: &[u8; 32]) -> DeviceCheck {
        match &self.device {
            None => DeviceCheck::Unpinned,
            // Not secret, but there is no reason to leak a timing difference either.
            Some(pinned) if constant_time_eq(pinned, digest) => DeviceCheck::Pinned,
            Some(_) => DeviceCheck::Mismatch,
        }
    }

    /// Whether this host committed `handle`.
    pub fn owns(&self, handle: u32) -> bool {
        self.owned.contains(&handle)
    }
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
        *slot = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn push_hex(text: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        text.push(DIGITS[usize::from(byte >> 4)] as char);
        text.push(DIGITS[usize::from(byte & 0x0f)] as char);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HostState {
        let mut state = HostState {
            device: Some([0xab; 32]),
            ..HostState::default()
        };
        state.owned.insert(0x00f9_f453);
        state.owned.insert(7);
        state
    }

    #[test]
    fn a_rendered_record_reads_back_unchanged() {
        let state = sample();
        let text = state.render();
        assert_eq!(
            text,
            format!(
                "{HEADER}\ndevice {}\nowned 00000007\nowned 00f9f453\n",
                "ab".repeat(32)
            )
        );
        assert_eq!(HostState::parse(text.as_bytes()), Ok(state));
        assert_eq!(
            HostState::parse(HostState::default().render().as_bytes()),
            Ok(HostState::default())
        );
    }

    #[test]
    fn anything_else_is_refused_rather_than_guessed() {
        assert_eq!(HostState::parse(b""), Err(StateError::BadHeader));
        assert_eq!(
            HostState::parse(b"cv3-host-state 2\n"),
            Err(StateError::BadHeader)
        );
        assert_eq!(HostState::parse(&[0xff, 0xfe]), Err(StateError::NotText));
        let upper = format!("{HEADER}\nowned 0000000A\n");
        assert_eq!(
            HostState::parse(upper.as_bytes()),
            Err(StateError::BadLine(2))
        );
        let short = format!("{HEADER}\nowned 07\n");
        assert_eq!(
            HostState::parse(short.as_bytes()),
            Err(StateError::BadLine(2))
        );
        let blank = format!("{HEADER}\n\n");
        assert_eq!(
            HostState::parse(blank.as_bytes()),
            Err(StateError::BadLine(2))
        );
        let twice = format!("{HEADER}\nowned 00000007\nowned 00000007\n");
        assert_eq!(
            HostState::parse(twice.as_bytes()),
            Err(StateError::DuplicateHandle(3))
        );
        let devices = format!("{HEADER}\ndevice {0}\ndevice {0}\n", "00".repeat(32));
        assert_eq!(
            HostState::parse(devices.as_bytes()),
            Err(StateError::DuplicateDevice(3))
        );
        let huge = vec![b'a'; MAX_RECORD_LEN + 1];
        assert_eq!(
            HostState::parse(&huge),
            Err(StateError::TooLarge(MAX_RECORD_LEN + 1))
        );
    }

    #[test]
    fn the_pin_is_compared_exactly() {
        let state = sample();
        assert_eq!(state.check_device(&[0xab; 32]), DeviceCheck::Pinned);
        let mut other = [0xab; 32];
        other[31] ^= 1;
        assert_eq!(state.check_device(&other), DeviceCheck::Mismatch);
        assert_eq!(
            HostState::default().check_device(&other),
            DeviceCheck::Unpinned
        );
        assert!(state.owns(7));
        assert!(!state.owns(8));
    }
}
