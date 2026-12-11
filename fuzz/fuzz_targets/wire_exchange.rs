#![no_main]

//! Drives one command exchange with arbitrary transfer results.
//!
//! Run with `cargo +nightly fuzz run wire_exchange`. The sensor chooses every announcement and body
//! length; whatever it sends, the exchange must finish with a reply or an error, never panic or ask
//! for more than its cap.

use cv3_wire::{Exchange, IoFailure, IoReply, MAX_REPLY_LEN, Transfer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut exchange = Exchange::new(vec![0u8; 44]);
    let mut input = data;
    for _ in 0..64 {
        let Some(transfer) = exchange.next_transfer() else {
            break;
        };
        if let Transfer::BulkIn { len, .. } = &transfer {
            assert!(*len <= MAX_REPLY_LEN);
        }
        let Some((&selector, rest)) = input.split_first() else {
            exchange.on_io_result(IoReply::Failed(IoFailure::Timeout));
            continue;
        };
        input = rest;
        let reply = match selector % 4 {
            0 => IoReply::Completed,
            1 => IoReply::Failed(IoFailure::Stall),
            _ => {
                let take = usize::from(selector >> 2).min(input.len());
                let (chunk, rest) = input.split_at(take);
                input = rest;
                IoReply::Data(chunk.to_vec())
            }
        };
        exchange.on_io_result(reply);
    }
    let _ = exchange.outcome();
});
