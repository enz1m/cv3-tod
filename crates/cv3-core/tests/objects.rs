//! The object store commands: the `0x0D` enumeration and the `0x0A` delete.
//!
//! Every expected parameter block is written out here from the vendor library's parameter lists,
//! never taken from the module under test.

mod common;

use common::{HANDLE, fixed_iv, opened_session};
use cv3_core::crypto;
use cv3_core::frame;
use cv3_core::objects::{DeleteObject, EnumerateObjects, ListError, ObjectError, ObjectList};
use cv3_core::proto::{self, attr, cmd};
use cv3_core::session::Session;
use cv3_core::transport::{ScriptedOutcome, ScriptedTransport, run};

fn command_iv() -> [u8; 16] {
    [0x61; 16]
}

/// A synthetic wrapped reply to `command` with `status` and `plaintext` inside the ciphertext.
fn object_reply(session: &Session, command: u16, status: u32, plaintext: &[u8]) -> Vec<u8> {
    let iv = fixed_iv();
    let ciphertext = crypto::encrypt_cbc(session.key().as_bytes(), &iv, plaintext);
    let mut body = frame::build_wrapped(
        command,
        attr::SESSION,
        session.handle,
        &iv,
        plaintext.len() as u32,
        &ciphertext,
    );
    body[20..24].copy_from_slice(&status.to_le_bytes());
    body[11] = proto::Encoding::WrappedReply as u8;
    body
}

fn list_plaintext(handles: &[u32]) -> Vec<u8> {
    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&3u32.to_le_bytes());
    plaintext.extend_from_slice(&(handles.len() as u32 * 4).to_le_bytes());
    for handle in handles {
        plaintext.extend_from_slice(&handle.to_le_bytes());
    }
    plaintext.resize(plaintext.len() + 8, 0);
    plaintext
}

fn expected_frame(session: &Session, command: u16, attribute: u8, tlv: &[u8]) -> Vec<u8> {
    session
        .wrap(
            command,
            attribute,
            tlv,
            64,
            &command_iv(),
            session.next_sequence(),
        )
        .expect("the constants build a frame")
}

fn assert_teardown(transport: &ScriptedTransport) {
    let sent = transport.sent();
    assert_eq!(sent[sent.len() - 2], frame::build_cancel_capture(HANDLE));
    assert_eq!(sent[sent.len() - 1], frame::build_close_handle(HANDLE));
}

#[test]
fn the_enumeration_is_the_vendor_request_and_returns_the_handles() {
    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    let mut tlv = Vec::new();
    for word in [0u32, 4, HANDLE, 0, 2, 0, 3, 1024] {
        tlv.extend_from_slice(&word.to_le_bytes());
    }
    let expected = expected_frame(&session, 0x0D, 0x45, &tlv);
    let body = object_reply(&session, 0x0D, 0, &list_plaintext(&[0x00f2_361f, 7]));
    transport.push(ScriptedOutcome::Reply { status: 0, body });

    let mut list = EnumerateObjects::new(session, command_iv());
    match run(&mut list, &mut transport).expect("the sensor answers") {
        ObjectList::Listed { handles, session } => {
            assert_eq!(handles, [0x00f2_361f, 7]);
            assert_eq!(session.handle, HANDLE, "the session stays open");
        }
        other => panic!("expected a list, got {other:?}"),
    }
    transport.assert_exhausted();
    assert_eq!(transport.sent().last(), Some(&expected));
}

#[test]
fn a_refused_enumeration_keeps_the_session_and_its_status() {
    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    let body = object_reply(&session, 0x0D, 0x0010_0015, &[0u8; 32]);
    transport.push(ScriptedOutcome::Reply {
        status: 0x0010_0015,
        body,
    });

    let mut list = EnumerateObjects::new(session, command_iv());
    match run(&mut list, &mut transport).expect("a refusal is an answer") {
        ObjectList::Refused {
            status,
            plaintext,
            session,
        } => {
            assert_eq!(status, 0x0010_0015);
            assert_eq!(plaintext, Some(vec![0u8; 32]));
            assert_eq!(session.handle, HANDLE);
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    let sent = transport.sent();
    assert_ne!(
        sent.last(),
        Some(&frame::build_close_handle(HANDLE)),
        "a refusal does not tear the session down"
    );
}

#[test]
fn a_list_that_is_not_a_handle_array_tears_down() {
    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    let mut plaintext = list_plaintext(&[1]);
    plaintext[4..8].copy_from_slice(&6u32.to_le_bytes());
    let body = object_reply(&session, 0x0D, 0, &plaintext);
    transport.push(ScriptedOutcome::Reply { status: 0, body });
    transport.push(ScriptedOutcome::ReplyWithoutBody);
    transport.push(ScriptedOutcome::ReplyWithoutBody);

    let mut list = EnumerateObjects::new(session, command_iv());
    let error = run(&mut list, &mut transport).expect_err("a misaligned list is refused");
    assert_eq!(error, ObjectError::MalformedList(ListError::Misaligned(6)));
    assert_teardown(&transport);
}

#[test]
fn the_delete_is_the_vendor_request_and_keeps_the_session() {
    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    let mut tlv = Vec::new();
    for word in [0u32, 4, HANDLE, 0, 4, 0x00f2_361f, 2, 0] {
        tlv.extend_from_slice(&word.to_le_bytes());
    }
    let expected = expected_frame(&session, 0x0A, 0x47, &tlv);
    let body = object_reply(&session, 0x0A, 0, &[]);
    transport.push(ScriptedOutcome::Reply { status: 0, body });

    let mut delete = DeleteObject::new(session, command_iv(), 0x00f2_361f);
    let deleted = run(&mut delete, &mut transport).expect("the sensor answers");
    assert!(deleted.is_deleted());
    assert_eq!(transport.sent().last(), Some(&expected));
    assert_eq!(cmd::DELETE_OBJECT, 0x0A);
}

#[test]
fn a_delete_of_an_unknown_handle_reports_the_status_and_keeps_the_session() {
    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    // The status the sensor answers for a handle it does not hold, with an undecryptable body.
    transport.push(ScriptedOutcome::Reply {
        status: 0x1B,
        body: object_reply(&session, 0x0A, 0x1B, &[])[..60].to_vec(),
    });

    let mut delete = DeleteObject::new(session, command_iv(), 0x7fff_fff0);
    let deleted = run(&mut delete, &mut transport).expect("an answer");
    assert_eq!(deleted.status, 0x1B);
    assert!(deleted.is_absent() && deleted.is_removed() && !deleted.is_deleted());
    assert_eq!(deleted.session.handle, HANDLE);
}

#[test]
fn a_delete_reply_without_a_body_is_neither_deleted_nor_absent() {
    for outcome in [
        ScriptedOutcome::ReplyWithoutBody,
        ScriptedOutcome::Reply {
            status: 0,
            body: Vec::new(),
        },
        ScriptedOutcome::Reply {
            status: 0x1B,
            body: Vec::new(),
        },
    ] {
        let mut transport = ScriptedTransport::default();
        let session = opened_session(&mut transport);
        transport.push(outcome);
        let mut delete = DeleteObject::new(session, command_iv(), 0x00f2_361f);
        let deleted = run(&mut delete, &mut transport).expect("an answer");
        assert!(!deleted.with_body);
        assert!(!deleted.is_deleted() && !deleted.is_absent() && !deleted.is_removed());
        assert_eq!(deleted.session.handle, HANDLE, "the session stays open");
    }
}

#[test]
fn a_wrong_sequence_or_a_transport_failure_tears_the_delete_down() {
    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    transport.push(ScriptedOutcome::Reply {
        status: proto::status::BAD_SEQUENCE,
        body: Vec::new(),
    });
    transport.push(ScriptedOutcome::ReplyWithoutBody);
    transport.push(ScriptedOutcome::ReplyWithoutBody);
    let mut delete = DeleteObject::new(session, command_iv(), 1);
    assert_eq!(
        run(&mut delete, &mut transport).expect_err("0x0f is not an answer"),
        ObjectError::WrongSequence
    );
    assert_teardown(&transport);

    let mut transport = ScriptedTransport::default();
    let session = opened_session(&mut transport);
    transport.push(ScriptedOutcome::Transport(
        cv3_core::TransportError::Timeout,
    ));
    transport.push(ScriptedOutcome::ReplyWithoutBody);
    transport.push(ScriptedOutcome::ReplyWithoutBody);
    let mut delete = DeleteObject::new(session, command_iv(), 1);
    assert!(matches!(
        run(&mut delete, &mut transport),
        Err(ObjectError::Transport(_))
    ));
    assert_teardown(&transport);
}
