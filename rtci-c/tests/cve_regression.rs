//! Permanent CVE & security-audit regression tests for `rtci-c`.

use std::ffi::CString;
use std::ptr::{self, NonNull};

use rtci_c::{
    RtciStatus, rtci_bytes_free, rtci_config_free, rtci_event_free_payload, rtci_pc_free,
    rtci_pc_handle_read, rtci_pc_new, rtci_pc_send_data, rtci_pc_write_rtp,
};

#[test]
fn ffi_rejects_oversized_buffer_lengths_without_ub_or_panic() {
    let ip = CString::new("127.0.0.1").unwrap();
    let dummy_byte: u8 = 0;

    // SAFETY: `pc` is created by `rtci_pc_new` and freed by `rtci_pc_free`; `dummy_byte` and
    // `ip` are valid pointers; oversized lengths are rejected before any slice construction.
    unsafe {
        let pc = rtci_pc_new(ptr::null(), 1_000);
        assert!(!pc.is_null());

        for bad_len in [
            usize::MAX,
            (isize::MAX as usize) + 1,
            isize::MAX as usize,
            32 * 1024 * 1024,
        ] {
            assert_eq!(
                rtci_pc_write_rtp(pc, 0, &dummy_byte, bad_len),
                RtciStatus::RtciErrInvalidArg,
                "rtci_pc_write_rtp must reject len={bad_len}"
            );
            assert_eq!(
                rtci_pc_send_data(pc, 0, &dummy_byte, bad_len, false),
                RtciStatus::RtciErrInvalidArg,
                "rtci_pc_send_data must reject len={bad_len}"
            );
            assert_eq!(
                rtci_pc_handle_read(
                    pc,
                    2_000,
                    &dummy_byte,
                    bad_len,
                    ip.as_ptr(),
                    5000,
                    ip.as_ptr(),
                    5001,
                ),
                RtciStatus::RtciErrInvalidArg,
                "rtci_pc_handle_read must reject len={bad_len}"
            );
        }

        // `rtci_bytes_free` with overflowing/huge len must return cleanly without overflow or UB.
        let dangling = NonNull::<u8>::dangling().as_ptr();
        rtci_bytes_free(dangling, usize::MAX);
        rtci_bytes_free(dangling, isize::MAX as usize);

        // Destructors safely accept NULL without panicking.
        rtci_bytes_free(ptr::null_mut(), usize::MAX);
        rtci_event_free_payload(ptr::null_mut());
        rtci_config_free(ptr::null_mut());
        rtci_pc_free(pc);
        rtci_pc_free(ptr::null_mut());
    }
}
