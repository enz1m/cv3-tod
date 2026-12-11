//! The sensor's object store: enumerating stored objects (`0x0D`) and deleting one (`0x0A`).
//!
//! ```text
//! host → sensor  0x0D wrapped, attr 0x45   TLV 32 bytes, plaintext 64
//!                                       (0,4,handle) (0,2,object type) (3,capacity)
//! sensor → host  wrapped reply             (3, n*4, u32 object handles…)
//!
//! host → sensor  0x0A wrapped, attr 0x47   TLV 32 bytes, plaintext 64
//!                                       (0,4,handle) (0,4,object) (2,0)
//! sensor → host  status 0 when the object is gone, 0x1B when it held no such object
//! ```
//!
//! **Read from the vendor's Linux TOD library** (`cv_enumerate_objects`, `cv_delete_object` and
//! the `cvif_fingerprint_delete` its `delete` vfunc calls). Each builds a parameter list and hands
//! it to the library's common command path:
//!
//! - A parameter is `u32 type, u32 length` followed by the value padded to four bytes. Type 0 is an
//!   input value, type 2 an input buffer (here the empty authorisation list), type 3 an output
//!   buffer: only its header is sent, and its length is the capacity the host offers.
//! - The attribute byte is `0x40 | 0x04 | 0x01`, plus `0x02` when the call carries a callback
//!   block. The delete call always passes one (even an empty one); the enumeration does not.
//! - A type-3 output comes back as one entry of the same shape. The enumeration's value is an
//!   array of little-endian `u32` object handles: the same handles a commit reply names and the
//!   match commands take.
//!
//! The vendor's fingerprint `delete` passes the template handle stored in the print, an empty
//! authorisation list and no callback, inside the open session. Nothing else is needed: deletion
//! is not gated by a second secret.
//!
//! Both operations own the [`Session`] they were built with. A sensor refusal (any status other
//! than `0x00` and `0x0F`) keeps the session open and returns it with the status, because the
//! caller decides what the refusal means (a delete of an object that is already gone is not a
//! fault). A delete reply without a body reports nothing about the object, so
//! [`Deleted`] counts neither as deleted nor as absent. A wrong sequence, a damaged reply, a transport failure and a cancellation tear the
//! session down with the sessionless `0x68` cancel and the `0x04` close, as every other wrapped
//! operation does; a teardown failure never replaces the original error.

use std::fmt;

use crate::crypto;
use crate::event::{Action, Event, TransportError};
use crate::operation::Operation;
use crate::proto::{self, attr, cmd};
use crate::session::{Session, Teardown, UnwrapError, WrapError};
use crate::tlv::scan_tlv;

/// Length of the `0x0D` and `0x0A` parameter blocks.
pub const OBJECT_TLV_LEN: usize = 32;
/// Plaintext length of both requests: the parameter block and the 32-byte token.
pub const OBJECT_PLAINTEXT_LEN: usize = OBJECT_TLV_LEN + crate::session::TOKEN_LEN;
/// Object type `0`: every type the session may see.
pub const ALL_OBJECT_TYPES: u16 = 0;
/// The status a delete answers for a handle the sensor does not hold (the vendor's invalid object
/// handle). The session stays usable.
pub const NO_SUCH_OBJECT: u32 = 0x1B;
/// Output capacity, in bytes, the host offers for the handle list.
///
/// The vendor rejects capacities above 4196 bytes; 1024 bytes hold 256 handles, far more than a
/// fingerprint store holds, and keep the reply inside one transfer.
pub const DEFAULT_LIST_CAPACITY: u32 = 1024;
/// The largest capacity the vendor library accepts.
pub const MAX_LIST_CAPACITY: u32 = 0x1064;
/// Tag of a type-3 output buffer, in a request and in a reply.
pub const OUTPUT_TAG: u32 = 3;

/// The 32-byte `0x0D` parameter block: `(0,4,handle) (0,2,type) (3,capacity)`.
pub fn enumerate_tlv(handle: u32, object_type: u16, capacity: u32) -> [u8; OBJECT_TLV_LEN] {
    let mut tlv = [0u8; OBJECT_TLV_LEN];
    put_entry(&mut tlv, 0, 0, 4, &handle.to_le_bytes());
    // A two-byte value occupies four bytes on the wire; the header keeps the real length.
    put_entry(&mut tlv, 12, 0, 2, &object_type.to_le_bytes());
    tlv[24..28].copy_from_slice(&OUTPUT_TAG.to_le_bytes());
    tlv[28..32].copy_from_slice(&capacity.to_le_bytes());
    tlv
}

/// The 32-byte `0x0A` parameter block: `(0,4,handle) (0,4,object) (2,0)`.
pub fn delete_tlv(handle: u32, object: u32) -> [u8; OBJECT_TLV_LEN] {
    let mut tlv = [0u8; OBJECT_TLV_LEN];
    put_entry(&mut tlv, 0, 0, 4, &handle.to_le_bytes());
    put_entry(&mut tlv, 12, 0, 4, &object.to_le_bytes());
    tlv[24..28].copy_from_slice(&2u32.to_le_bytes());
    tlv
}

fn put_entry(tlv: &mut [u8], at: usize, tag: u32, len: u32, value: &[u8]) {
    tlv[at..at + 4].copy_from_slice(&tag.to_le_bytes());
    tlv[at + 4..at + 8].copy_from_slice(&len.to_le_bytes());
    tlv[at + 8..at + 8 + value.len()].copy_from_slice(value);
}

/// Why an enumeration reply's plaintext is not a handle list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListError {
    /// The plaintext holds no complete TLV header.
    Empty,
    /// The first entry is not the type-3 output the request asked for.
    UnexpectedTag(u32),
    /// The entry declares more bytes than the plaintext holds.
    Truncated { declared: u32, present: usize },
    /// The declared length is not a whole number of `u32` handles.
    Misaligned(u32),
    /// The sensor returned more bytes than the host offered.
    OverCapacity { declared: u32, capacity: u32 },
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the object list reply holds no entry"),
            Self::UnexpectedTag(tag) => {
                write!(
                    f,
                    "the object list reply starts with tag {tag}, not the output tag 3"
                )
            }
            Self::Truncated { declared, present } => write!(
                f,
                "the object list declares {declared} bytes but only {present} are present"
            ),
            Self::Misaligned(len) => {
                write!(
                    f,
                    "the object list is {len} bytes, not a whole number of handles"
                )
            }
            Self::OverCapacity { declared, capacity } => write!(
                f,
                "the object list is {declared} bytes, more than the {capacity} offered"
            ),
        }
    }
}

impl std::error::Error for ListError {}

/// Decodes the handle list from a decrypted `0x0D` reply.
///
/// Pure and total: every input returns a value or a [`ListError`], never a panic. Trailing bytes
/// after the entry are the reply's zero padding and are ignored.
pub fn parse_object_list(plaintext: &[u8], capacity: u32) -> Result<Vec<u32>, ListError> {
    let scan = scan_tlv(plaintext);
    let Some(entry) = scan.entries.first() else {
        return Err(ListError::Empty);
    };
    if entry.tag != OUTPUT_TAG {
        return Err(ListError::UnexpectedTag(entry.tag));
    }
    if entry.is_truncated() {
        return Err(ListError::Truncated {
            declared: entry.declared_len,
            present: entry.value.len(),
        });
    }
    if entry.declared_len > capacity {
        return Err(ListError::OverCapacity {
            declared: entry.declared_len,
            capacity,
        });
    }
    if entry.declared_len % 4 != 0 {
        return Err(ListError::Misaligned(entry.declared_len));
    }
    Ok(entry
        .value
        .as_chunks::<4>()
        .0
        .iter()
        .map(|word| u32::from_le_bytes(*word))
        .collect())
}

/// Why an object command did not complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectError {
    /// The sensor rejected the wrap sequence (`0x0F`).
    WrongSequence,
    /// The command completed without an announced body.
    MissingReply,
    /// The reply body could not be validated or decrypted.
    MalformedReply(UnwrapError),
    /// The reply decrypted but is not a handle list.
    MalformedList(ListError),
    /// The wrapped command could not be built (a host-side programming error).
    Build(WrapError),
    /// The transport failed.
    Transport(TransportError),
    /// The operation was cancelled.
    Cancelled,
    /// An event that cannot occur in this state arrived.
    UnexpectedEvent,
    /// `start` or `step` was called after the operation finished.
    AlreadyFinished,
}

impl fmt::Display for ObjectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSequence => {
                f.write_str("sensor rejected the wrap sequence (status 0x0f) on an object command")
            }
            Self::MissingReply => f.write_str("sensor answered an object command without a body"),
            Self::MalformedReply(error) => write!(f, "malformed object reply: {error}"),
            Self::MalformedList(error) => write!(f, "malformed object list: {error}"),
            Self::Build(error) => write!(f, "cannot build the object command: {error}"),
            Self::Transport(error) => {
                write!(f, "transport failed during an object command: {error}")
            }
            Self::Cancelled => f.write_str("object command cancelled"),
            Self::UnexpectedEvent => {
                f.write_str("unexpected event while waiting for an object reply")
            }
            Self::AlreadyFinished => f.write_str("operation has already finished"),
        }
    }
}

impl std::error::Error for ObjectError {}

/// The outcome of an enumeration the sensor answered.
#[derive(Debug, PartialEq, Eq)]
pub enum ObjectList {
    /// Status `0x00`: the handles the session can see, in the sensor's order.
    Listed {
        /// The object handles.
        handles: Vec<u32>,
        /// The still-open session.
        session: Session,
    },
    /// Another non-zero status; the session is still open.
    Refused {
        /// The status word.
        status: u32,
        /// The refusal's decrypted body, when it carried one that decrypted.
        plaintext: Option<Vec<u8>>,
        /// The still-open session.
        session: Session,
    },
}

/// The outcome of a delete the sensor answered.
#[derive(Debug, PartialEq, Eq)]
pub struct Deleted {
    /// The sensor's status: `0x00` when the object was deleted.
    pub status: u32,
    /// Whether the reply carried a body. A zero-length reply leaves the outcome unknown.
    pub with_body: bool,
    /// The still-open session.
    pub session: Session,
}

impl Deleted {
    /// Whether the sensor reported the object deleted.
    pub fn is_deleted(&self) -> bool {
        self.with_body && self.status == proto::status::OK
    }

    /// Whether the sensor reported that it holds no such object.
    pub fn is_absent(&self) -> bool {
        self.with_body && self.status == NO_SUCH_OBJECT
    }

    /// Whether the object is known to be gone: deleted now, or never held.
    pub fn is_removed(&self) -> bool {
        self.is_deleted() || self.is_absent()
    }
}

#[derive(Debug)]
enum State {
    NotStarted,
    WaitingReply,
    /// The original error is held until the best-effort teardown has run.
    TearingDown {
        original: ObjectError,
        teardown: Teardown,
    },
    Done,
}

/// What one exchange produced before the caller-specific interpretation.
struct Answer {
    status: u32,
    with_body: bool,
    plaintext: Option<Vec<u8>>,
    session: Session,
}

/// One wrapped request and its reply, with the shared failure handling.
struct Exchange {
    session: Option<Session>,
    handle: u32,
    command: u16,
    attribute: u8,
    tlv: [u8; OBJECT_TLV_LEN],
    iv: [u8; crypto::BLOCK_LEN],
    state: State,
}

enum Progress {
    Send(Vec<u8>),
    Answered(Answer),
    Failed(ObjectError),
}

impl Exchange {
    fn new(
        session: Session,
        command: u16,
        attribute: u8,
        tlv: [u8; OBJECT_TLV_LEN],
        iv: [u8; crypto::BLOCK_LEN],
    ) -> Self {
        Self {
            handle: session.handle,
            session: Some(session),
            command,
            attribute,
            tlv,
            iv,
            state: State::NotStarted,
        }
    }

    fn fail(&mut self, error: ObjectError) -> Progress {
        self.session = None;
        let mut teardown = Teardown::new(self.handle);
        match teardown.start() {
            Action::Send(frame) => {
                self.state = State::TearingDown {
                    original: error,
                    teardown,
                };
                Progress::Send(frame)
            }
            _ => {
                self.state = State::Done;
                Progress::Failed(error)
            }
        }
    }

    fn start(&mut self) -> Progress {
        if !matches!(self.state, State::NotStarted) {
            self.state = State::Done;
            return Progress::Failed(ObjectError::AlreadyFinished);
        }
        let built = match self.session.as_ref() {
            Some(session) => session.wrap(
                self.command,
                self.attribute,
                &self.tlv,
                OBJECT_PLAINTEXT_LEN,
                &self.iv,
                session.next_sequence(),
            ),
            None => {
                self.state = State::Done;
                return Progress::Failed(ObjectError::AlreadyFinished);
            }
        };
        match built {
            Ok(frame) => {
                self.state = State::WaitingReply;
                Progress::Send(frame)
            }
            Err(error) => self.fail(ObjectError::Build(error)),
        }
    }

    fn on_reply(&mut self, status: u32, body: Vec<u8>) -> Progress {
        let has_body = !body.is_empty();
        if let Some(session) = self.session.as_mut() {
            session.note_wrapped_reply(has_body, status);
        }
        if status == proto::status::BAD_SEQUENCE {
            return self.fail(ObjectError::WrongSequence);
        }
        let plaintext = if has_body {
            let unwrapped = match self.session.as_ref() {
                Some(session) => session.key().unwrap(&body),
                None => return self.fail(ObjectError::AlreadyFinished),
            };
            match unwrapped {
                Ok(reply) => Some(reply.plaintext),
                // A refusal's body is diagnostic only; an undecryptable one does not matter.
                Err(_) if status != proto::status::OK => None,
                Err(error) => return self.fail(ObjectError::MalformedReply(error)),
            }
        } else {
            None
        };
        match self.session.take() {
            Some(session) => {
                self.state = State::Done;
                Progress::Answered(Answer {
                    status,
                    with_body: has_body,
                    plaintext,
                    session,
                })
            }
            None => {
                self.state = State::Done;
                Progress::Failed(ObjectError::AlreadyFinished)
            }
        }
    }

    fn step(&mut self, event: Event) -> Progress {
        match std::mem::replace(&mut self.state, State::Done) {
            State::WaitingReply => match event {
                Event::Reply { status, body } => self.on_reply(status, body),
                Event::ReplyWithoutBody => self.on_reply(0, Vec::new()),
                Event::Transport(error) => self.fail(ObjectError::Transport(error)),
                Event::Cancelled => self.fail(ObjectError::Cancelled),
                Event::Finger => self.fail(ObjectError::UnexpectedEvent),
            },
            State::TearingDown {
                original,
                mut teardown,
            } => match teardown.step(event) {
                Action::Send(frame) => {
                    self.state = State::TearingDown { original, teardown };
                    Progress::Send(frame)
                }
                _ => Progress::Failed(original),
            },
            State::NotStarted => Progress::Failed(ObjectError::UnexpectedEvent),
            State::Done => Progress::Failed(ObjectError::AlreadyFinished),
        }
    }
}

/// The wrapped `0x0D` enumeration of the objects the session can see.
pub struct EnumerateObjects {
    exchange: Exchange,
    capacity: u32,
}

impl EnumerateObjects {
    /// Lists every object type with the default capacity.
    pub fn new(session: Session, iv: [u8; crypto::BLOCK_LEN]) -> Self {
        Self::with(session, iv, ALL_OBJECT_TYPES, DEFAULT_LIST_CAPACITY)
    }

    /// Lists one object type, offering `capacity` bytes (clamped to `4..=4196`).
    pub fn with(
        session: Session,
        iv: [u8; crypto::BLOCK_LEN],
        object_type: u16,
        capacity: u32,
    ) -> Self {
        let capacity = capacity.clamp(4, MAX_LIST_CAPACITY);
        let tlv = enumerate_tlv(session.handle, object_type, capacity);
        Self {
            exchange: Exchange::new(session, cmd::ENUMERATE_OBJECTS, attr::SESSION, tlv, iv),
            capacity,
        }
    }

    fn resolve(&mut self, progress: Progress) -> Action<Result<ObjectList, ObjectError>> {
        match progress {
            Progress::Send(frame) => Action::Send(frame),
            Progress::Failed(error) => Action::Finish(Err(error)),
            Progress::Answered(answer) => {
                if answer.status != proto::status::OK {
                    return Action::Finish(Ok(ObjectList::Refused {
                        status: answer.status,
                        plaintext: answer.plaintext,
                        session: answer.session,
                    }));
                }
                let plaintext = answer.plaintext.unwrap_or_default();
                // A reply with no body at all is an empty store.
                if plaintext.is_empty() {
                    return Action::Finish(Ok(ObjectList::Listed {
                        handles: Vec::new(),
                        session: answer.session,
                    }));
                }
                match parse_object_list(&plaintext, self.capacity) {
                    Ok(handles) => Action::Finish(Ok(ObjectList::Listed {
                        handles,
                        session: answer.session,
                    })),
                    Err(error) => {
                        // The session is intact; a list we cannot read still must not leak it.
                        let handle = answer.session.handle;
                        drop(answer.session);
                        self.exchange.handle = handle;
                        match self.exchange.fail(ObjectError::MalformedList(error)) {
                            Progress::Send(frame) => Action::Send(frame),
                            Progress::Failed(error) => Action::Finish(Err(error)),
                            Progress::Answered(_) => {
                                Action::Finish(Err(ObjectError::AlreadyFinished))
                            }
                        }
                    }
                }
            }
        }
    }
}

impl Operation for EnumerateObjects {
    type Output = Result<ObjectList, ObjectError>;

    fn start(&mut self) -> Action<Self::Output> {
        let progress = self.exchange.start();
        self.resolve(progress)
    }

    fn step(&mut self, event: Event) -> Action<Self::Output> {
        let progress = self.exchange.step(event);
        self.resolve(progress)
    }
}

/// The wrapped `0x0A` delete of one stored object.
pub struct DeleteObject {
    exchange: Exchange,
}

impl DeleteObject {
    /// Deletes `object` through the open `session`.
    pub fn new(session: Session, iv: [u8; crypto::BLOCK_LEN], object: u32) -> Self {
        let tlv = delete_tlv(session.handle, object);
        Self {
            exchange: Exchange::new(session, cmd::DELETE_OBJECT, attr::CAPTURE, tlv, iv),
        }
    }

    fn resolve(progress: Progress) -> Action<Result<Deleted, ObjectError>> {
        match progress {
            Progress::Send(frame) => Action::Send(frame),
            Progress::Failed(error) => Action::Finish(Err(error)),
            Progress::Answered(answer) => Action::Finish(Ok(Deleted {
                status: answer.status,
                with_body: answer.with_body,
                session: answer.session,
            })),
        }
    }
}

impl Operation for DeleteObject {
    type Output = Result<Deleted, ObjectError>;

    fn start(&mut self) -> Action<Self::Output> {
        Self::resolve(self.exchange.start())
    }

    fn step(&mut self, event: Event) -> Action<Self::Output> {
        Self::resolve(self.exchange.step(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list_plaintext(tag: u32, declared: u32, handles: &[u32], padding: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&declared.to_le_bytes());
        for handle in handles {
            bytes.extend_from_slice(&handle.to_le_bytes());
        }
        bytes.resize(bytes.len() + padding, 0);
        bytes
    }

    #[test]
    fn the_request_blocks_are_the_vendor_parameter_lists() {
        let tlv = enumerate_tlv(0x1122_3344, 0, 1024);
        assert_eq!(
            tlv,
            [
                0, 0, 0, 0, 4, 0, 0, 0, 0x44, 0x33, 0x22, 0x11, //
                0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, //
                3, 0, 0, 0, 0, 4, 0, 0,
            ]
        );
        let tlv = delete_tlv(7, 0xA1B2_C3D4);
        assert_eq!(
            tlv,
            [
                0, 0, 0, 0, 4, 0, 0, 0, 7, 0, 0, 0, //
                0, 0, 0, 0, 4, 0, 0, 0, 0xD4, 0xC3, 0xB2, 0xA1, //
                2, 0, 0, 0, 0, 0, 0, 0,
            ]
        );
        assert_eq!(OBJECT_PLAINTEXT_LEN, 64);
    }

    #[test]
    fn a_list_reply_decodes_its_handles_and_ignores_padding() {
        let plaintext = list_plaintext(3, 8, &[0x10, 0x2000_0001], 12);
        assert_eq!(
            parse_object_list(&plaintext, 1024),
            Ok(vec![0x10, 0x2000_0001])
        );
        let empty = list_plaintext(3, 0, &[], 8);
        assert_eq!(parse_object_list(&empty, 1024), Ok(vec![]));
    }

    #[test]
    fn a_damaged_list_is_refused_not_guessed() {
        assert_eq!(parse_object_list(&[], 1024), Err(ListError::Empty));
        assert_eq!(parse_object_list(&[3, 0, 0], 1024), Err(ListError::Empty));
        assert_eq!(
            parse_object_list(&list_plaintext(2, 4, &[1], 0), 1024),
            Err(ListError::UnexpectedTag(2))
        );
        assert_eq!(
            parse_object_list(&list_plaintext(3, 12, &[1], 0), 1024),
            Err(ListError::Truncated {
                declared: 12,
                present: 4
            })
        );
        assert_eq!(
            parse_object_list(&list_plaintext(3, 6, &[1, 2], 0), 1024),
            Err(ListError::Misaligned(6))
        );
        assert_eq!(
            parse_object_list(&list_plaintext(3, 8, &[1, 2], 0), 4),
            Err(ListError::OverCapacity {
                declared: 8,
                capacity: 4
            })
        );
        assert_eq!(
            parse_object_list(&list_plaintext(3, u32::MAX, &[1], 0), 1024),
            Err(ListError::Truncated {
                declared: u32::MAX,
                present: 4
            })
        );
    }
}
