//! A new instance handles each event. Only the host counter survives.
use std::cell::RefCell;

thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn qora_alloc(len: usize) -> usize {
    INPUT.with_borrow_mut(|buf| {
        buf.resize(len, 0);
        buf.as_mut_ptr() as usize
    })
}

#[no_mangle]
pub extern "C" fn qora_request_v1(ptr: usize, len: usize) -> u64 {
    let count = INPUT.with_borrow(|buf| {
        assert_eq!((ptr, len), (buf.as_ptr() as usize, buf.len()));
        let event: serde_json::Value = serde_json::from_slice(buf).unwrap();
        event["counter"].as_u64().unwrap()
    });
    let reply: &[u8] = match count {
        0 => br#"{"respond":{"status":400,"body":"missing tenant"}}"#,
        1..=3 => br#"{"set":{"x-tier":"trial"}}"#,
        _ => br#"{"reroute":"/quota"}"#,
    };
    ((reply.as_ptr() as u64) << 32) | reply.len() as u64
}
