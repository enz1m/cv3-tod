#![no_main]

//! Feeds arbitrary bytes to the parsers behind object-store replies and the host record.
//!
//! Run with `cargo +nightly fuzz run object_reply`. Every parser must return a value or an error
//! for any input, and a host record that parses must render back to the same record.

use cv3_core::host_state::HostState;
use cv3_core::objects::{MAX_LIST_CAPACITY, parse_object_list};
use cv3_core::print::PrintPayload;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let capacity = data
        .first()
        .map_or(0, |byte| u32::from(*byte) * 16)
        .min(MAX_LIST_CAPACITY);
    if let Ok(handles) = parse_object_list(data, capacity) {
        assert!(handles.len() * 4 <= capacity as usize);
    }
    let _ = PrintPayload::decode(data);

    if let Ok(state) = HostState::parse(data) {
        let rendered = state.render();
        assert_eq!(HostState::parse(rendered.as_bytes()), Ok(state));
    }
});
