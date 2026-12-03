//! C FFI bridge for linking `pocket_ui_app` as a `#![no_std]` staticlib
//! directly into EDK2's `PocketUiApp.efi` (compiled by EDK2 GCC + GenFw).

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::ptr;
use core::slice;

use crate::{cstr_bytes_to_string, BootEntryInfo, DashboardState, McpUiSnapshot, PocketDashboard, Tab};

#[cfg(all(not(test), target_os = "none"))]
extern "C" {
    fn PocketUefiAlloc(size: usize) -> *mut u8;
    fn PocketUefiFree(ptr: *mut u8);
    fn PocketUefiLog(msg: *const u8, len: usize);
}

#[cfg(all(not(test), target_os = "none"))]
struct Edk2Allocator;

#[cfg(all(not(test), target_os = "none"))]
unsafe impl GlobalAlloc for Edk2Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(8);
        let size = layout.size().max(1);
        let total = match size
            .checked_add(align)
            .and_then(|s| s.checked_add(core::mem::size_of::<usize>()))
        {
            Some(t) => t,
            None => return ptr::null_mut(),
        };
        let raw = PocketUefiAlloc(total);
        if raw.is_null() {
            return ptr::null_mut();
        }
        let base = raw as usize;
        let aligned = (base + core::mem::size_of::<usize>() + align - 1) & !(align - 1);
        *((aligned - core::mem::size_of::<usize>()) as *mut usize) = base;
        aligned as *mut u8
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let raw = *((ptr as usize - core::mem::size_of::<usize>()) as *const usize) as *mut u8;
        PocketUefiFree(raw);
    }
}

#[cfg(all(not(test), target_os = "none"))]
#[global_allocator]
static ALLOCATOR: Edk2Allocator = Edk2Allocator;

#[cfg(all(not(test), target_os = "none"))]
#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    use core::fmt::Write;
    struct LogBuf([u8; 256], usize);
    impl Write for LogBuf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            for &b in s.as_bytes() {
                if self.1 < self.0.len() {
                    self.0[self.1] = b;
                    self.1 += 1;
                }
            }
            Ok(())
        }
    }
    let mut buf = LogBuf([0; 256], 0);
    let _ = core::fmt::write(&mut buf, format_args!("PocketJS PANIC: {}", info));
    unsafe {
        PocketUefiLog(buf.0.as_ptr(), buf.1);
    }
    loop {
        core::hint::spin_loop();
    }
}

#[repr(C)]
pub struct PocketBootEntryC {
    pub number: u16,
    pub is_next: u8,
    pub label: [u8; 96],
}

#[repr(C)]
pub struct PocketUiSnapshotC {
    pub board_name: [u8; 64],
    pub firmware_ver: [u8; 64],
    pub rtc_text: [u8; 48],
    pub banner_msg: [u8; 160],
    pub active_tab: u32,
    pub selected_row: u32,
    pub boot_count: u32,
    pub boot_entries: *const PocketBootEntryC,

    pub mcp_available: u8,
    pub mcp_enabled: u8,
    pub mcp_listening: u8,
    pub mcp_has_ip: u8,
    pub mcp_ip: [u8; 4],
    pub mcp_port: u16,
    pub mcp_total_requests: u64,
    pub mcp_total_tool_calls: u64,
    pub mcp_last_method: [u8; 64],
    pub mcp_last_tool: [u8; 64],
    pub mcp_status_message: [u8; 128],
}

#[no_mangle]
pub extern "C" fn pocket_ui_create(logical_w: u32, logical_h: u32) -> *mut c_void {
    let dash = Box::new(PocketDashboard::new(logical_w, logical_h));
    Box::into_raw(dash) as *mut c_void
}

#[no_mangle]
pub unsafe extern "C" fn pocket_ui_destroy(ctx: *mut c_void) {
    if !ctx.is_null() {
        drop(Box::from_raw(ctx as *mut PocketDashboard));
    }
}

#[no_mangle]
pub unsafe extern "C" fn pocket_ui_render_argb(
    ctx: *mut c_void,
    snap: *const PocketUiSnapshotC,
    fb_ptr: *mut u8,
    fb_len: usize,
    scale: u32,
) {
    if ctx.is_null() || snap.is_null() || fb_ptr.is_null() {
        return;
    }
    let dash = &mut *(ctx as *mut PocketDashboard);
    let s = &*snap;

    let tab = match s.active_tab {
        0 => Tab::Overview,
        1 => Tab::Boot,
        2 => Tab::Mcp,
        _ => Tab::Settings,
    };

    let mut boot_entries = Vec::new();
    if !s.boot_entries.is_null() && s.boot_count > 0 {
        let slice_entries = slice::from_raw_parts(s.boot_entries, s.boot_count as usize);
        for e in slice_entries {
            boot_entries.push(BootEntryInfo {
                number: e.number,
                label: cstr_bytes_to_string(&e.label),
                is_next: e.is_next != 0,
            });
        }
    }

    let state = DashboardState {
        board_name: cstr_bytes_to_string(&s.board_name),
        firmware_ver: cstr_bytes_to_string(&s.firmware_ver),
        rtc_text: cstr_bytes_to_string(&s.rtc_text),
        active_tab: tab,
        selected_row: s.selected_row as usize,
        boot_entries,
        mcp: McpUiSnapshot {
            available: s.mcp_available != 0,
            enabled: s.mcp_enabled != 0,
            listening: s.mcp_listening != 0,
            has_ip: s.mcp_has_ip != 0,
            ip: s.mcp_ip,
            port: s.mcp_port,
            total_requests: s.mcp_total_requests,
            total_tool_calls: s.mcp_total_tool_calls,
            last_method: cstr_bytes_to_string(&s.mcp_last_method),
            last_tool: cstr_bytes_to_string(&s.mcp_last_tool),
            status_message: cstr_bytes_to_string(&s.mcp_status_message),
        },
        banner_msg: cstr_bytes_to_string(&s.banner_msg),
    };

    let fb = slice::from_raw_parts_mut(fb_ptr, fb_len);
    dash.render_argb(&state, fb, scale);
}

#[no_mangle]
pub unsafe extern "C" fn pocket_ui_tab_count() -> u32 {
    Tab::ALL.len() as u32
}

// Keep unused String import referenced
fn _keep_string(_: String) {}
