//! Memory-safe `#![no_std]` Rust HTTP/1.1 + JSON-RPC 2.0 + MCP Streamable HTTP
//! (2025-03-26) protocol engine for `edk2-rk3576` (`McpServerDxe`).
//!
//! Exports the exact C ABI defined in `McpProtocol.h` so `McpServerDxe` links
//! `libmcp_server_rs.a` directly in place of `McpProtocol.c`.

#![cfg_attr(not(test), no_std)]
#![allow(clippy::missing_safety_doc)]

use core::ffi::c_void;
use core::slice;

pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";
pub const MCP_SERVER_NAME: &str = "edk2-rk3576-mcp-rs";
pub const MCP_SERVER_VERSION: &str = "0.4.0-rust";
pub const MCP_DEFAULT_SESSION_ID: &str = "rk3576-uefi-session-1";
pub const MCP_MAX_REQUEST_BYTES: usize = 32 * 1024;
pub const MCP_MAX_RESPONSE_BYTES: usize = 64 * 1024;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/* ---- C ABI types matching McpProtocol.h ---- */

#[repr(C)]
pub struct McpStrBuf {
    pub data: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub overflow: bool,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum McpHttpParseState {
    Incomplete = 0,
    Ready = 1,
    BadRequest = 2,
}

#[repr(C)]
pub struct McpHttpRequest {
    pub method: [u8; 16],
    pub path: [u8; 128],
    pub session_id: [u8; 64],
    pub header_len: usize,
    pub content_length: usize,
    pub body: *const u8,
    pub body_len: usize,
}

#[repr(C)]
pub struct McpBackendOps {
    pub context: *mut c_void,
    pub on_activity: Option<extern "C" fn(*mut c_void, *const u8, *const u8)>,
    pub get_system_info: Option<extern "C" fn(*mut c_void, *mut McpStrBuf) -> bool>,
    pub list_boot_options: Option<extern "C" fn(*mut c_void, *mut McpStrBuf) -> bool>,
    pub set_boot_next: Option<extern "C" fn(*mut c_void, i32, i32, *mut McpStrBuf) -> bool>,
    pub list_variables:
        Option<extern "C" fn(*mut c_void, *const u8, *const u8, u32, *mut McpStrBuf) -> bool>,
    pub get_variable:
        Option<extern "C" fn(*mut c_void, *const u8, *const u8, *mut McpStrBuf) -> bool>,
    pub set_variable: Option<
        extern "C" fn(*mut c_void, *const u8, *const u8, *const u8, u32, *mut McpStrBuf) -> bool,
    >,
    pub list_hii_settings: Option<extern "C" fn(*mut c_void, u32, *mut McpStrBuf) -> bool>,
    pub describe_hii_form: Option<extern "C" fn(*mut c_void, *const u8, *mut McpStrBuf) -> bool>,
    pub get_hii_config: Option<extern "C" fn(*mut c_void, *const u8, *mut McpStrBuf) -> bool>,
    pub set_hii_config: Option<extern "C" fn(*mut c_void, *const u8, *mut McpStrBuf) -> bool>,
    pub reset_system: Option<extern "C" fn(*mut c_void, *const u8, *mut McpStrBuf) -> bool>,
    pub set_boot_order: Option<extern "C" fn(*mut c_void, *const u8, *mut McpStrBuf) -> bool>,
    pub set_boot_option_state:
        Option<extern "C" fn(*mut c_void, i32, i32, bool, *mut McpStrBuf) -> bool>,
    pub get_network_info: Option<extern "C" fn(*mut c_void, *mut McpStrBuf) -> bool>,
    pub set_network_config: Option<
        extern "C" fn(
            *mut c_void,
            u32,
            *const u8,
            *const u8,
            *const u8,
            *const u8,
            *mut McpStrBuf,
        ) -> bool,
    >,
    pub set_time:
        Option<extern "C" fn(*mut c_void, u16, u8, u8, u8, u8, u8, *mut McpStrBuf) -> bool>,
    pub set_hii_value: Option<
        extern "C" fn(
            *mut c_void,
            *const u8,
            *const u8,
            u32,
            u32,
            u64,
            bool,
            *const u8,
            *mut McpStrBuf,
        ) -> bool,
    >,
    pub get_secure_boot_status: Option<extern "C" fn(*mut c_void, *mut McpStrBuf) -> bool>,
    pub set_secure_boot:
        Option<extern "C" fn(*mut c_void, i32, i32, bool, *mut McpStrBuf) -> bool>,
    pub get_debug_log: Option<extern "C" fn(*mut c_void, u32, *mut McpStrBuf) -> bool>,
    pub factory_reset: Option<extern "C" fn(*mut c_void, bool, *mut McpStrBuf) -> bool>,
    pub list_devices: Option<extern "C" fn(*mut c_void, *mut McpStrBuf) -> bool>,
    pub list_files: Option<extern "C" fn(*mut c_void, i32, *const u8, *mut McpStrBuf) -> bool>,
    pub add_boot_option:
        Option<extern "C" fn(*mut c_void, u32, *const u8, *const u8, bool, *mut McpStrBuf) -> bool>,
}

/* ---- Safe bounded string builder ---- */

struct StrBufWriter<'a> {
    buf: &'a mut [u8],
    len: usize,
    overflow: bool,
}

impl<'a> StrBufWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        if !buf.is_empty() {
            buf[0] = 0;
        }
        Self {
            buf,
            len: 0,
            overflow: false,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    fn push_bytes(&mut self, src: &[u8]) {
        if self.buf.is_empty() {
            self.overflow = true;
            return;
        }
        let avail = self.buf.len().saturating_sub(1).saturating_sub(self.len);
        let n = src.len().min(avail);
        if n < src.len() {
            self.overflow = true;
        }
        self.buf[self.len..self.len + n].copy_from_slice(&src[..n]);
        self.len += n;
        self.buf[self.len] = 0;
    }

    fn push_str(&mut self, s: &str) {
        self.push_bytes(s.as_bytes());
    }

    fn push_byte(&mut self, b: u8) {
        self.push_bytes(&[b]);
    }

    fn push_hex_byte(&mut self, byte: u8) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.push_bytes(&[HEX[(byte >> 4) as usize], HEX[(byte & 0x0f) as usize]]);
    }

    fn push_u64(&mut self, mut val: u64) {
        if val == 0 {
            self.push_byte(b'0');
            return;
        }
        let mut tmp = [0u8; 24];
        let mut pos = 0usize;
        while val > 0 && pos < tmp.len() {
            tmp[pos] = b'0' + (val % 10) as u8;
            val /= 10;
            pos += 1;
        }
        while pos > 0 {
            pos -= 1;
            self.push_byte(tmp[pos]);
        }
    }

    fn push_i64(&mut self, val: i64) {
        if val < 0 {
            self.push_byte(b'-');
            let mag = (-(val + 1)) as u64 + 1;
            self.push_u64(mag);
        } else {
            self.push_u64(val as u64);
        }
    }

    fn push_json_escaped(&mut self, src: &[u8]) {
        for &c in src {
            match c {
                b'"' => self.push_str("\\\""),
                b'\\' => self.push_str("\\\\"),
                0x08 => self.push_str("\\b"),
                0x0c => self.push_str("\\f"),
                b'\n' => self.push_str("\\n"),
                b'\r' => self.push_str("\\r"),
                b'\t' => self.push_str("\\t"),
                0x00..=0x1f => {
                    self.push_str("\\u00");
                    self.push_hex_byte(c);
                }
                _ => self.push_byte(c),
            }
        }
    }
}

/* ---- C-buffer bridge helpers ---- */

unsafe fn c_strlen(ptr: *const u8) -> usize {
    if ptr.is_null() {
        return 0;
    }
    let mut n = 0usize;
    while *ptr.add(n) != 0 {
        n += 1;
    }
    n
}

unsafe fn c_str_bytes<'a>(ptr: *const u8) -> &'a [u8] {
    if ptr.is_null() {
        &[]
    } else {
        slice::from_raw_parts(ptr, c_strlen(ptr))
    }
}

fn cstr_array_bytes(arr: &[u8]) -> &[u8] {
    let end = arr.iter().position(|&b| b == 0).unwrap_or(arr.len());
    &arr[..end]
}

fn copy_to_cstr_buf(src: &[u8], dst: &mut [u8]) {
    if dst.is_empty() {
        return;
    }
    let n = src.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

/* ---- Exported McpBuf* FFI functions ---- */

#[no_mangle]
pub unsafe extern "C" fn McpBufInit(buf: *mut McpStrBuf, storage: *mut u8, cap: usize) {
    if buf.is_null() {
        return;
    }
    (*buf).data = storage;
    (*buf).len = 0;
    (*buf).cap = cap;
    (*buf).overflow = false;
    if !storage.is_null() && cap > 0 {
        *storage = 0;
    }
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendMem(buf: *mut McpStrBuf, src: *const u8, len: usize) {
    if buf.is_null() || (*buf).data.is_null() || (*buf).cap == 0 || src.is_null() {
        return;
    }
    let dst = slice::from_raw_parts_mut((*buf).data, (*buf).cap);
    let src_slice = slice::from_raw_parts(src, len);
    let avail = dst.len().saturating_sub(1).saturating_sub((*buf).len);
    let n = src_slice.len().min(avail);
    if n < src_slice.len() {
        (*buf).overflow = true;
    }
    dst[(*buf).len..(*buf).len + n].copy_from_slice(&src_slice[..n]);
    (*buf).len += n;
    dst[(*buf).len] = 0;
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendStr(buf: *mut McpStrBuf, s: *const u8) {
    if !s.is_null() {
        McpBufAppendMem(buf, s, c_strlen(s));
    }
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendChar(buf: *mut McpStrBuf, ch: u8) {
    McpBufAppendMem(buf, &ch as *const u8, 1);
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendU64(buf: *mut McpStrBuf, val: u64) {
    let mut tmp = [0u8; 32];
    let mut w = StrBufWriter::new(&mut tmp);
    w.push_u64(val);
    let bytes = w.as_bytes();
    McpBufAppendMem(buf, bytes.as_ptr(), bytes.len());
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendI64(buf: *mut McpStrBuf, val: i64) {
    let mut tmp = [0u8; 32];
    let mut w = StrBufWriter::new(&mut tmp);
    w.push_i64(val);
    let bytes = w.as_bytes();
    McpBufAppendMem(buf, bytes.as_ptr(), bytes.len());
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendHexByte(buf: *mut McpStrBuf, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let pair = [HEX[(byte >> 4) as usize], HEX[(byte & 0x0f) as usize]];
    McpBufAppendMem(buf, pair.as_ptr(), 2);
}

#[no_mangle]
pub unsafe extern "C" fn McpBufAppendJsonEscaped(buf: *mut McpStrBuf, s: *const u8) {
    if buf.is_null() || (*buf).data.is_null() || (*buf).cap == 0 || s.is_null() {
        return;
    }
    for &c in c_str_bytes(s) {
        match c {
            b'"' => McpBufAppendMem(buf, b"\\\"".as_ptr(), 2),
            b'\\' => McpBufAppendMem(buf, b"\\\\".as_ptr(), 2),
            0x08 => McpBufAppendMem(buf, b"\\b".as_ptr(), 2),
            0x0c => McpBufAppendMem(buf, b"\\f".as_ptr(), 2),
            b'\n' => McpBufAppendMem(buf, b"\\n".as_ptr(), 2),
            b'\r' => McpBufAppendMem(buf, b"\\r".as_ptr(), 2),
            b'\t' => McpBufAppendMem(buf, b"\\t".as_ptr(), 2),
            0x00..=0x1f => {
                McpBufAppendMem(buf, b"\\u00".as_ptr(), 4);
                McpBufAppendHexByte(buf, c);
            }
            _ => McpBufAppendChar(buf, c),
        }
    }
}

/* ---- Safe HTTP/1.1 request parser ---- */

fn eq_ignore_ascii_case(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|(&x, &y)| x.to_ascii_lowercase() == y.to_ascii_lowercase())
}

fn parse_dec_usize(mut s: &[u8]) -> Option<usize> {
    while let Some((&b, rest)) = s.split_first() {
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            s = rest;
        } else {
            break;
        }
    }
    if s.is_empty() {
        return None;
    }
    let mut val = 0usize;
    let mut digits = 0usize;
    for &b in s {
        if b.is_ascii_digit() {
            val = val.checked_mul(10)?.checked_add((b - b'0') as usize)?;
            digits += 1;
        } else {
            break;
        }
    }
    if digits == 0 {
        None
    } else {
        Some(val)
    }
}

#[no_mangle]
pub unsafe extern "C" fn McpHttpParseRequest(
    raw: *const u8,
    raw_len: usize,
    out: *mut McpHttpRequest,
) -> McpHttpParseState {
    if raw.is_null() || out.is_null() {
        return McpHttpParseState::BadRequest;
    }
    let data = slice::from_raw_parts(raw, raw_len);

    let header_end = match data.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(pos) => pos + 4,
        None => {
            return if raw_len >= MCP_MAX_REQUEST_BYTES {
                McpHttpParseState::BadRequest
            } else {
                McpHttpParseState::Incomplete
            };
        }
    };

    let req = &mut *out;
    req.method[0] = 0;
    req.path[0] = 0;
    req.session_id[0] = 0;
    req.header_len = header_end;
    req.content_length = 0;
    req.body = raw.add(header_end);
    req.body_len = 0;

    let hdr_bytes = &data[..header_end - 2];
    let first_crlf = match hdr_bytes.windows(2).position(|w| w == b"\r\n") {
        Some(p) => p,
        None => return McpHttpParseState::BadRequest,
    };
    let req_line = &hdr_bytes[..first_crlf];
    let sp1 = match req_line.iter().position(|&b| b == b' ') {
        Some(p) if p > 0 && p < req.method.len() => p,
        _ => return McpHttpParseState::BadRequest,
    };
    copy_to_cstr_buf(&req_line[..sp1], &mut req.method);

    let after_sp1 = &req_line[sp1 + 1..];
    let path_end = after_sp1
        .iter()
        .position(|&b| b == b' ')
        .unwrap_or(after_sp1.len());
    if path_end == 0 || path_end >= req.path.len() {
        return McpHttpParseState::BadRequest;
    }
    let raw_path = &after_sp1[..path_end];
    let clean_path = match raw_path.iter().position(|&b| b == b'?') {
        Some(q) => &raw_path[..q],
        None => raw_path,
    };
    copy_to_cstr_buf(clean_path, &mut req.path);

    let mut pos = first_crlf + 2;
    while pos < hdr_bytes.len() {
        let rest = &hdr_bytes[pos..];
        let line_len = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .unwrap_or(rest.len());
        let line = &rest[..line_len];
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let mut val = &line[colon + 1..];
            while let Some((&b, r)) = val.split_first() {
                if b == b' ' || b == b'\t' {
                    val = r;
                } else {
                    break;
                }
            }
            if eq_ignore_ascii_case(name, b"Content-Length") {
                match parse_dec_usize(val) {
                    Some(cl) => req.content_length = cl,
                    None => return McpHttpParseState::BadRequest,
                }
            } else if eq_ignore_ascii_case(name, b"Mcp-Session-Id") {
                copy_to_cstr_buf(val, &mut req.session_id);
            }
        }
        pos += line_len + 2;
    }

    if header_end
        .checked_add(req.content_length)
        .map_or(true, |total| total > MCP_MAX_REQUEST_BYTES)
    {
        return McpHttpParseState::BadRequest;
    }
    if raw_len < header_end + req.content_length {
        return McpHttpParseState::Incomplete;
    }

    req.body = raw.add(header_end);
    req.body_len = req.content_length;
    McpHttpParseState::Ready
}

/* ---- Safe minimal top-level JSON scanner ---- */

fn skip_ws(s: &[u8], mut pos: usize) -> usize {
    while pos < s.len() && matches!(s[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    pos
}

fn skip_json_value(s: &[u8], mut pos: usize) -> usize {
    pos = skip_ws(s, pos);
    if pos >= s.len() {
        return s.len();
    }
    match s[pos] {
        b'"' => {
            pos += 1;
            while pos < s.len() {
                if s[pos] == b'\\' {
                    pos = (pos + 2).min(s.len());
                } else if s[pos] == b'"' {
                    return pos + 1;
                } else {
                    pos += 1;
                }
            }
            s.len()
        }
        b'{' | b'[' => {
            let open = s[pos];
            let close = if open == b'{' { b'}' } else { b']' };
            let mut depth = 0usize;
            while pos < s.len() {
                if s[pos] == b'"' {
                    pos = skip_json_value(s, pos);
                    continue;
                }
                if s[pos] == open {
                    depth += 1;
                } else if s[pos] == close {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return pos + 1;
                    }
                }
                pos += 1;
            }
            s.len()
        }
        _ => {
            while pos < s.len() && !matches!(s[pos], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                pos += 1;
            }
            pos
        }
    }
}

fn json_extract_raw<'a>(json: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut pos = skip_ws(json, 0);
    if pos >= json.len() || json[pos] != b'{' {
        return None;
    }
    pos += 1;
    while pos < json.len() {
        pos = skip_ws(json, pos);
        if pos >= json.len() || json[pos] == b'}' {
            return None;
        }
        if json[pos] == b',' {
            pos += 1;
            continue;
        }
        if json[pos] != b'"' {
            return None;
        }
        let k_start = pos + 1;
        pos = skip_json_value(json, pos);
        if pos <= k_start {
            return None;
        }
        let k_end = pos - 1;
        pos = skip_ws(json, pos);
        if pos >= json.len() || json[pos] != b':' {
            return None;
        }
        let v_start = skip_ws(json, pos + 1);
        let v_end = skip_json_value(json, v_start);
        if &json[k_start..k_end] == key {
            return Some(&json[v_start..v_end]);
        }
        pos = v_end;
    }
    None
}

fn json_extract_string(json: &[u8], key: &[u8], out: &mut [u8]) -> bool {
    if out.is_empty() {
        return false;
    }
    out[0] = 0;
    let val = match json_extract_raw(json, key) {
        Some(v) if v.len() >= 2 && v[0] == b'"' && v[v.len() - 1] == b'"' => &v[1..v.len() - 1],
        _ => return false,
    };
    let mut w = 0usize;
    let mut i = 0usize;
    while i < val.len() && w + 1 < out.len() {
        if val[i] == b'\\' && i + 1 < val.len() {
            i += 1;
            out[w] = match val[i] {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'"' => b'"',
                b'\\' => b'\\',
                b'/' => b'/',
                other => other,
            };
            w += 1;
        } else {
            out[w] = val[i];
            w += 1;
        }
        i += 1;
    }
    out[w] = 0;
    true
}

fn json_extract_i64(json: &[u8], key: &[u8]) -> Option<i64> {
    let val = json_extract_raw(json, key)?;
    if val.is_empty() {
        return None;
    }
    let (neg, digits) = if val[0] == b'-' {
        (true, &val[1..])
    } else {
        (false, val)
    };
    if digits.is_empty() {
        return None;
    }
    let mut acc = 0i64;
    for &b in digits {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as i64)?;
    }
    Some(if neg { -acc } else { acc })
}

fn json_extract_bool(json: &[u8], key: &[u8]) -> Option<bool> {
    match json_extract_raw(json, key)? {
        b"true" => Some(true),
        b"false" => Some(false),
        _ => None,
    }
}

#[no_mangle]
pub unsafe extern "C" fn McpJsonExtractRawField(
    json: *const u8,
    json_len: usize,
    key: *const u8,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> bool {
    if json.is_null() || key.is_null() || out_ptr.is_null() || out_len.is_null() {
        return false;
    }
    let j = slice::from_raw_parts(json, json_len);
    let k = c_str_bytes(key);
    match json_extract_raw(j, k) {
        Some(v) => {
            *out_ptr = v.as_ptr();
            *out_len = v.len();
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn McpJsonExtractString(
    json: *const u8,
    json_len: usize,
    key: *const u8,
    out: *mut u8,
    out_cap: usize,
) -> bool {
    if json.is_null() || key.is_null() || out.is_null() || out_cap == 0 {
        return false;
    }
    let j = slice::from_raw_parts(json, json_len);
    let k = c_str_bytes(key);
    let dst = slice::from_raw_parts_mut(out, out_cap);
    json_extract_string(j, k, dst)
}

#[no_mangle]
pub unsafe extern "C" fn McpJsonExtractInt(
    json: *const u8,
    json_len: usize,
    key: *const u8,
    out_val: *mut i64,
) -> bool {
    if json.is_null() || key.is_null() || out_val.is_null() {
        return false;
    }
    let j = slice::from_raw_parts(json, json_len);
    let k = c_str_bytes(key);
    match json_extract_i64(j, k) {
        Some(v) => {
            *out_val = v;
            true
        }
        None => false,
    }
}

#[no_mangle]
pub unsafe extern "C" fn McpJsonExtractBool(
    json: *const u8,
    json_len: usize,
    key: *const u8,
    out_val: *mut bool,
) -> bool {
    if json.is_null() || key.is_null() || out_val.is_null() {
        return false;
    }
    let j = slice::from_raw_parts(json, json_len);
    let k = c_str_bytes(key);
    match json_extract_bool(j, k) {
        Some(v) => {
            *out_val = v;
            true
        }
        None => false,
    }
}

/* ---- Tool catalog (24 UEFI tools) ---- */

const TOOLS_LIST_JSON: &str = concat!(
    r#"{"tools":["#,
    r#"{"name":"uefi_get_system_info","description":"Get RK3576 board, UEFI firmware, RTC clock, memory, SMBIOS, and MCP network status.","inputSchema":{"type":"object","properties":{}}},"#,
    r#"{"name":"uefi_list_boot_options","description":"List UEFI Boot#### entries, BootOrder, BootCurrent, BootNext, and Timeout.","inputSchema":{"type":"object","properties":{}}},"#,
    r#"{"name":"uefi_set_boot_next","description":"Set UEFI BootNext option number (0..65535, or -1 to leave unchanged) and/or boot Timeout in seconds.","inputSchema":{"type":"object","properties":{"boot_number":{"type":"integer","description":"Boot option number, e.g. 1 for Boot0001"},"timeout":{"type":"integer","description":"Optional UEFI boot timeout in seconds"}}}},"#,
    r#"{"name":"uefi_list_variables","description":"Enumerate UEFI NVRAM variables with optional name prefix, vendor GUID filter, and limit.","inputSchema":{"type":"object","properties":{"prefix":{"type":"string"},"guid":{"type":"string"},"limit":{"type":"integer"}}}},"#,
    r#"{"name":"uefi_get_variable","description":"Read a UEFI variable by name and vendor GUID (defaults to EFI_GLOBAL_VARIABLE).","inputSchema":{"type":"object","properties":{"name":{"type":"string"},"guid":{"type":"string"}},"required":["name"]}},"#,
    r#"{"name":"uefi_set_variable","description":"Write or delete a UEFI variable (empty hex_data deletes the variable).","inputSchema":{"type":"object","properties":{"name":{"type":"string"},"guid":{"type":"string"},"hex_data":{"type":"string","description":"Hex-encoded bytes; empty string deletes variable"},"attributes":{"type":"integer","description":"UEFI variable attributes bitmask (default 7 = NV|BS|RT)"}},"required":["name"]}},"#,
    r#"{"name":"uefi_list_hii_settings","description":"List installed UEFI HII FormSets (GUID and title).","inputSchema":{"type":"object","properties":{"limit":{"type":"integer"}}}},"#,
    r#"{"name":"uefi_describe_hii_form","description":"Parse a UEFI HII FormSet IFR package into readable settings, options, varstore info, and current values.","inputSchema":{"type":"object","properties":{"guid":{"type":"string","description":"FormSet GUID from uefi_list_hii_settings"}},"required":["guid"]}},"#,
    r#"{"name":"uefi_get_hii_config","description":"Extract HII configuration string using EFI_HII_CONFIG_ROUTING_PROTOCOL->ExtractConfig.","inputSchema":{"type":"object","properties":{"request":{"type":"string","description":"UEFI HII ConfigRequest string (GUID=...&NAME=...&PATH=...)"}},"required":["request"]}},"#,
    r#"{"name":"uefi_set_hii_config","description":"Apply HII configuration string using EFI_HII_CONFIG_ROUTING_PROTOCOL->RouteConfig.","inputSchema":{"type":"object","properties":{"configuration":{"type":"string","description":"UEFI HII ConfigResp string"}},"required":["configuration"]}},"#,
    r#"{"name":"uefi_reset","description":"Reset or power off the board: cold, warm, shutdown, or maskrom (Rockchip USB flashing mode).","inputSchema":{"type":"object","properties":{"mode":{"type":"string","enum":["cold","warm","shutdown","maskrom"],"description":"Reset mode"}},"required":["mode"]}},"#,
    r#"{"name":"uefi_set_boot_order","description":"Set UEFI BootOrder from a comma-separated list of boot option numbers (e.g. '0,5,8,10').","inputSchema":{"type":"object","properties":{"order":{"type":"string","description":"Comma-separated decimal boot option numbers"}},"required":["order"]}},"#,
    r#"{"name":"uefi_set_boot_option_state","description":"Enable/disable (active flag) or delete a UEFI Boot#### option.","inputSchema":{"type":"object","properties":{"boot_number":{"type":"integer","description":"Boot option number, e.g. 5 for Boot0005"},"active":{"type":"boolean","description":"Set LOAD_OPTION_ACTIVE flag"},"delete":{"type":"boolean","description":"If true, delete Boot#### and remove from BootOrder"}},"required":["boot_number"]}},"#,
    r#"{"name":"uefi_get_network_info","description":"List UEFI IPv4 network interfaces (MAC, policy, IP, netmask, gateway, MCP listener status).","inputSchema":{"type":"object","properties":{}}},"#,
    r#"{"name":"uefi_set_network_config","description":"Configure a UEFI NIC IPv4 interface to dhcp or static IPv4.","inputSchema":{"type":"object","properties":{"nic_index":{"type":"integer","description":"NIC index from uefi_get_network_info (default 0)"},"mode":{"type":"string","enum":["dhcp","static"]},"ip":{"type":"string","description":"Static IPv4 address (required for static)"},"netmask":{"type":"string","description":"Static subnet mask (default 255.255.255.0)"},"gateway":{"type":"string","description":"Optional default gateway IPv4"}},"required":["mode"]}},"#,
    r#"{"name":"uefi_set_time","description":"Set UEFI RTC clock (UTC).","inputSchema":{"type":"object","properties":{"year":{"type":"integer"},"month":{"type":"integer"},"day":{"type":"integer"},"hour":{"type":"integer"},"minute":{"type":"integer"},"second":{"type":"integer"}},"required":["year","month","day","hour","minute","second"]}},"#,
    r#"{"name":"uefi_set_hii_value","description":"Set a UEFI HII efivarstore field by variable name, GUID, byte offset, and integer or string value (use uefi_describe_hii_form first).","inputSchema":{"type":"object","properties":{"name":{"type":"string","description":"varStore name from uefi_describe_hii_form"},"guid":{"type":"string","description":"varGuid from uefi_describe_hii_form"},"offset":{"type":"integer","description":"Byte offset within the varStore (default 0)"},"size":{"type":"integer","description":"Integer width in bytes: 1, 2, 4, or 8 (default 1)"},"value":{"type":"integer","description":"Integer value to write"},"string_value":{"type":"string","description":"UTF-8 string to write as UTF-16LE (for string HII fields)"}},"required":["name","guid"]}},"#,
    r#"{"name":"uefi_get_secure_boot_status","description":"Get UEFI Secure Boot state (SecureBoot, SetupMode, AuditMode, DeployedMode, SecureBootEnable, CustomMode, and PK/KEK/db/dbx sizes).","inputSchema":{"type":"object","properties":{}}},"#,
    r#"{"name":"uefi_set_secure_boot","description":"Configure UEFI Secure Boot: enable/disable SecureBootEnable, toggle CustomMode, or enroll default PK/KEK/db/dbx keys.","inputSchema":{"type":"object","properties":{"enable":{"type":"boolean","description":"Enable or disable SecureBootEnable"},"custom_mode":{"type":"boolean","description":"Enable or disable CustomMode"},"enroll_default_keys":{"type":"boolean","description":"If true, enroll firmware default PK/KEK/db/dbx keys"}}}},"#,
    r#"{"name":"uefi_get_debug_log","description":"Read the tail of the UEFI 2MB circular memory debug log buffer.","inputSchema":{"type":"object","properties":{"tail_bytes":{"type":"integer","description":"Number of trailing bytes to return (default 8192, max 32768)"}}}},"#,
    r#"{"name":"uefi_factory_reset","description":"Erase all UEFI/platform NVRAM settings (Reset All Settings / F9) and schedule a cold reboot.","inputSchema":{"type":"object","properties":{"confirm":{"type":"boolean","description":"Must be true to perform factory reset"}},"required":["confirm"]}},"#,
    r#"{"name":"uefi_list_devices","description":"Enumerate UEFI detected hardware: GOP displays, BlockIo storage volumes, PCIe devices, and USB devices.","inputSchema":{"type":"object","properties":{}}},"#,
    r#"{"name":"uefi_list_files","description":"List mounted UEFI FAT/ESP filesystems (when fs_index omitted) or directory entries inside a filesystem.","inputSchema":{"type":"object","properties":{"fs_index":{"type":"integer","description":"Filesystem index from uefi_list_files"},"path":{"type":"string","description":"Directory path using backslashes, default '\\'"}}}},"#,
    r#"{"name":"uefi_add_boot_option","description":"Add a new UEFI Boot#### option pointing to an .efi file on a mounted filesystem.","inputSchema":{"type":"object","properties":{"fs_index":{"type":"integer","description":"Filesystem index from uefi_list_files"},"file_path":{"type":"string","description":"EFI executable path, e.g. \\EFI\\BOOT\\BOOTAA64.EFI"},"description":{"type":"string","description":"Human-readable boot option title"},"append_to_order":{"type":"boolean","description":"Append to BootOrder (default true)"}},"required":["fs_index","file_path","description"]}}"#,
    r#"]}"#
);

/* ---- HTTP response & JSON-RPC 2.0 router ---- */

fn write_http_response(
    resp_buf: &mut [u8],
    status_code: i64,
    status_text: &str,
    content_type: Option<&str>,
    session_id: Option<&str>,
    body: &[u8],
) -> usize {
    let mut w = StrBufWriter::new(resp_buf);
    w.push_str("HTTP/1.1 ");
    w.push_i64(status_code);
    w.push_byte(b' ');
    w.push_str(status_text);
    w.push_str("\r\nAccess-Control-Allow-Origin: *\r\n");
    w.push_str("Access-Control-Allow-Methods: POST, GET, OPTIONS\r\n");
    w.push_str("Access-Control-Allow-Headers: Content-Type, Accept, Mcp-Session-Id\r\n");
    w.push_str("Access-Control-Expose-Headers: Mcp-Session-Id\r\n");
    if let Some(sid) = session_id {
        if !sid.is_empty() {
            w.push_str("Mcp-Session-Id: ");
            w.push_str(sid);
            w.push_str("\r\n");
        }
    }
    if let Some(ct) = content_type {
        if !ct.is_empty() {
            w.push_str("Content-Type: ");
            w.push_str(ct);
            w.push_str("\r\n");
        }
    }
    w.push_str("Content-Length: ");
    w.push_u64(body.len() as u64);
    w.push_str("\r\nConnection: close\r\n\r\n");
    if !body.is_empty() {
        w.push_bytes(body);
    }
    w.len
}

fn write_jsonrpc_error(out: &mut StrBufWriter<'_>, id_raw: Option<&[u8]>, code: i64, msg: &str) {
    out.push_str(r#"{"jsonrpc":"2.0","id":"#);
    match id_raw {
        Some(id) if !id.is_empty() => out.push_bytes(id),
        _ => out.push_str("null"),
    }
    out.push_str(r#","error":{"code":"#);
    out.push_i64(code);
    out.push_str(r#","message":""#);
    out.push_json_escaped(msg.as_bytes());
    out.push_str(r#""}}"#);
}

static mut TOOL_RESULT_STORAGE: [u8; 48 * 1024] = [0u8; 48 * 1024];
static mut JSON_OUT_STORAGE: [u8; 56 * 1024] = [0u8; 56 * 1024];

fn notify_activity(ops: Option<&McpBackendOps>, method_cstr: &[u8], tool_cstr: &[u8]) {
    if let Some(o) = ops {
        if let Some(cb) = o.on_activity {
            cb(o.context, method_cstr.as_ptr(), tool_cstr.as_ptr());
        }
    }
}

unsafe fn dispatch_tool_call(
    params: &[u8],
    id_raw: Option<&[u8]>,
    ops: Option<&McpBackendOps>,
    json_out: &mut StrBufWriter<'_>,
) {
    let mut tool_name_buf = [0u8; 64];
    if !json_extract_string(params, b"name", &mut tool_name_buf) {
        write_jsonrpc_error(json_out, id_raw, -32602, "tools/call missing params.name");
        return;
    }
    let tool_name = cstr_array_bytes(&tool_name_buf);
    let args = json_extract_raw(params, b"arguments").unwrap_or(b"{}");

    notify_activity(ops, b"tools/call\0", &tool_name_buf);

    let storage_ptr = core::ptr::addr_of_mut!(TOOL_RESULT_STORAGE) as *mut u8;
    let storage_cap = 48 * 1024;
    let mut tool_buf = McpStrBuf {
        data: storage_ptr,
        len: 0,
        cap: storage_cap,
        overflow: false,
    };
    *storage_ptr = 0;

    let ok = match ops {
        None => {
            McpBufAppendStr(&mut tool_buf, b"MCP backend not attached\0".as_ptr());
            false
        }
        Some(o) => match tool_name {
            b"uefi_get_system_info" => o
                .get_system_info
                .map_or(false, |f| f(o.context, &mut tool_buf)),
            b"uefi_list_boot_options" => o
                .list_boot_options
                .map_or(false, |f| f(o.context, &mut tool_buf)),
            b"uefi_set_boot_next" => {
                let boot_num = json_extract_i64(args, b"boot_number").unwrap_or(-1) as i32;
                let timeout = json_extract_i64(args, b"timeout").unwrap_or(-1) as i32;
                o.set_boot_next
                    .map_or(false, |f| f(o.context, boot_num, timeout, &mut tool_buf))
            }
            b"uefi_list_variables" => {
                let mut prefix = [0u8; 64];
                let mut guid = [0u8; 48];
                json_extract_string(args, b"prefix", &mut prefix);
                json_extract_string(args, b"guid", &mut guid);
                let limit = json_extract_i64(args, b"limit")
                    .map(|v| v.clamp(1, 256) as u32)
                    .unwrap_or(64);
                o.list_variables.map_or(false, |f| {
                    f(
                        o.context,
                        prefix.as_ptr(),
                        guid.as_ptr(),
                        limit,
                        &mut tool_buf,
                    )
                })
            }
            b"uefi_get_variable" => {
                let mut name = [0u8; 128];
                let mut guid = [0u8; 48];
                if !json_extract_string(args, b"name", &mut name) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_get_variable requires arguments.name",
                    );
                    return;
                }
                json_extract_string(args, b"guid", &mut guid);
                o.get_variable
                    .map_or(false, |f| f(o.context, name.as_ptr(), guid.as_ptr(), &mut tool_buf))
            }
            b"uefi_set_variable" => {
                let mut name = [0u8; 128];
                let mut guid = [0u8; 48];
                let mut hex_data = [0u8; 4096];
                if !json_extract_string(args, b"name", &mut name) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_set_variable requires arguments.name",
                    );
                    return;
                }
                json_extract_string(args, b"guid", &mut guid);
                json_extract_string(args, b"hex_data", &mut hex_data);
                let attrs = json_extract_i64(args, b"attributes").unwrap_or(7) as u32;
                o.set_variable.map_or(false, |f| {
                    f(
                        o.context,
                        name.as_ptr(),
                        guid.as_ptr(),
                        hex_data.as_ptr(),
                        attrs,
                        &mut tool_buf,
                    )
                })
            }
            b"uefi_list_hii_settings" => {
                let limit = json_extract_i64(args, b"limit")
                    .map(|v| v.clamp(1, 128) as u32)
                    .unwrap_or(32);
                o.list_hii_settings
                    .map_or(false, |f| f(o.context, limit, &mut tool_buf))
            }
            b"uefi_describe_hii_form" => {
                let mut guid = [0u8; 48];
                if !json_extract_string(args, b"guid", &mut guid) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_describe_hii_form requires arguments.guid",
                    );
                    return;
                }
                o.describe_hii_form
                    .map_or(false, |f| f(o.context, guid.as_ptr(), &mut tool_buf))
            }
            b"uefi_get_hii_config" => {
                let mut req = [0u8; 512];
                if !json_extract_string(args, b"request", &mut req) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_get_hii_config requires arguments.request",
                    );
                    return;
                }
                o.get_hii_config
                    .map_or(false, |f| f(o.context, req.as_ptr(), &mut tool_buf))
            }
            b"uefi_set_hii_config" => {
                let mut cfg = [0u8; 1024];
                if !json_extract_string(args, b"configuration", &mut cfg) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_set_hii_config requires arguments.configuration",
                    );
                    return;
                }
                o.set_hii_config
                    .map_or(false, |f| f(o.context, cfg.as_ptr(), &mut tool_buf))
            }
            b"uefi_reset" => {
                let mut mode = [0u8; 32];
                if !json_extract_string(args, b"mode", &mut mode) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_reset requires arguments.mode",
                    );
                    return;
                }
                o.reset_system
                    .map_or(false, |f| f(o.context, mode.as_ptr(), &mut tool_buf))
            }
            b"uefi_set_boot_order" => {
                let mut order = [0u8; 256];
                if !json_extract_string(args, b"order", &mut order) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_set_boot_order requires arguments.order",
                    );
                    return;
                }
                o.set_boot_order
                    .map_or(false, |f| f(o.context, order.as_ptr(), &mut tool_buf))
            }
            b"uefi_set_boot_option_state" => {
                let boot_num = match json_extract_i64(args, b"boot_number") {
                    Some(v) if (0..=0xffff).contains(&v) => v as i32,
                    _ => {
                        write_jsonrpc_error(
                            json_out,
                            id_raw,
                            -32602,
                            "uefi_set_boot_option_state requires valid arguments.boot_number",
                        );
                        return;
                    }
                };
                let active_tri = match json_extract_bool(args, b"active") {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => -1,
                };
                let delete_val = json_extract_bool(args, b"delete").unwrap_or(false);
                o.set_boot_option_state.map_or(false, |f| {
                    f(o.context, boot_num, active_tri, delete_val, &mut tool_buf)
                })
            }
            b"uefi_get_network_info" => o
                .get_network_info
                .map_or(false, |f| f(o.context, &mut tool_buf)),
            b"uefi_set_network_config" => {
                let mut mode = [0u8; 16];
                let mut ip = [0u8; 32];
                let mut mask = [0u8; 32];
                let mut gw = [0u8; 32];
                if !json_extract_string(args, b"mode", &mut mode) {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_set_network_config requires arguments.mode",
                    );
                    return;
                }
                let nic_index = json_extract_i64(args, b"nic_index").unwrap_or(0).max(0) as u32;
                json_extract_string(args, b"ip", &mut ip);
                json_extract_string(args, b"netmask", &mut mask);
                json_extract_string(args, b"gateway", &mut gw);
                o.set_network_config.map_or(false, |f| {
                    f(
                        o.context,
                        nic_index,
                        mode.as_ptr(),
                        ip.as_ptr(),
                        mask.as_ptr(),
                        gw.as_ptr(),
                        &mut tool_buf,
                    )
                })
            }
            b"uefi_set_time" => {
                let (year, month, day, hour, minute, second) = match (
                    json_extract_i64(args, b"year"),
                    json_extract_i64(args, b"month"),
                    json_extract_i64(args, b"day"),
                    json_extract_i64(args, b"hour"),
                    json_extract_i64(args, b"minute"),
                    json_extract_i64(args, b"second"),
                ) {
                    (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(s)) => {
                        (y as u16, mo as u8, d as u8, h as u8, mi as u8, s as u8)
                    }
                    _ => {
                        write_jsonrpc_error(
                            json_out,
                            id_raw,
                            -32602,
                            "uefi_set_time requires year, month, day, hour, minute, second",
                        );
                        return;
                    }
                };
                o.set_time.map_or(false, |f| {
                    f(
                        o.context,
                        year,
                        month,
                        day,
                        hour,
                        minute,
                        second,
                        &mut tool_buf,
                    )
                })
            }
            b"uefi_set_hii_value" => {
                let mut name = [0u8; 128];
                let mut guid = [0u8; 48];
                let mut str_val = [0u8; 256];
                if !json_extract_string(args, b"name", &mut name)
                    || !json_extract_string(args, b"guid", &mut guid)
                {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_set_hii_value requires arguments.name and arguments.guid",
                    );
                    return;
                }
                let offset = json_extract_i64(args, b"offset").unwrap_or(0).max(0) as u32;
                let raw_size = json_extract_i64(args, b"size").unwrap_or(1);
                let size = match raw_size {
                    1 | 2 | 4 | 8 => raw_size as u32,
                    _ => 1,
                };
                let int_val = json_extract_i64(args, b"value").unwrap_or(0) as u64;
                let has_str = json_extract_string(args, b"string_value", &mut str_val);
                o.set_hii_value.map_or(false, |f| {
                    f(
                        o.context,
                        name.as_ptr(),
                        guid.as_ptr(),
                        offset,
                        size,
                        int_val,
                        has_str,
                        str_val.as_ptr(),
                        &mut tool_buf,
                    )
                })
            }
            b"uefi_get_secure_boot_status" => o
                .get_secure_boot_status
                .map_or(false, |f| f(o.context, &mut tool_buf)),
            b"uefi_set_secure_boot" => {
                let enable_tri = match json_extract_bool(args, b"enable") {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => -1,
                };
                let custom_tri = match json_extract_bool(args, b"custom_mode") {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => -1,
                };
                let enroll_def = json_extract_bool(args, b"enroll_default_keys").unwrap_or(false);
                o.set_secure_boot.map_or(false, |f| {
                    f(o.context, enable_tri, custom_tri, enroll_def, &mut tool_buf)
                })
            }
            b"uefi_get_debug_log" => {
                let tail = json_extract_i64(args, b"tail_bytes")
                    .map(|v| v.clamp(1, 32768) as u32)
                    .unwrap_or(8192);
                o.get_debug_log
                    .map_or(false, |f| f(o.context, tail, &mut tool_buf))
            }
            b"uefi_factory_reset" => {
                let confirm = json_extract_bool(args, b"confirm").unwrap_or(false);
                o.factory_reset
                    .map_or(false, |f| f(o.context, confirm, &mut tool_buf))
            }
            b"uefi_list_devices" => o
                .list_devices
                .map_or(false, |f| f(o.context, &mut tool_buf)),
            b"uefi_list_files" => {
                let fs_index = json_extract_i64(args, b"fs_index").unwrap_or(-1) as i32;
                let mut path = [0u8; 256];
                json_extract_string(args, b"path", &mut path);
                o.list_files
                    .map_or(false, |f| f(o.context, fs_index, path.as_ptr(), &mut tool_buf))
            }
            b"uefi_add_boot_option" => {
                let mut file_path = [0u8; 256];
                let mut desc = [0u8; 128];
                let fs_index = match json_extract_i64(args, b"fs_index") {
                    Some(v) if v >= 0 => v as u32,
                    _ => {
                        write_jsonrpc_error(
                            json_out,
                            id_raw,
                            -32602,
                            "uefi_add_boot_option requires fs_index, file_path, and description",
                        );
                        return;
                    }
                };
                if !json_extract_string(args, b"file_path", &mut file_path)
                    || !json_extract_string(args, b"description", &mut desc)
                {
                    write_jsonrpc_error(
                        json_out,
                        id_raw,
                        -32602,
                        "uefi_add_boot_option requires fs_index, file_path, and description",
                    );
                    return;
                }
                let append = json_extract_bool(args, b"append_to_order").unwrap_or(true);
                o.add_boot_option.map_or(false, |f| {
                    f(
                        o.context,
                        fs_index,
                        file_path.as_ptr(),
                        desc.as_ptr(),
                        append,
                        &mut tool_buf,
                    )
                })
            }
            _ => {
                write_jsonrpc_error(json_out, id_raw, -32601, "Unknown MCP tool");
                return;
            }
        },
    };

    let result_bytes = slice::from_raw_parts(tool_buf.data, tool_buf.len);
    json_out.push_str(r#"{"jsonrpc":"2.0","id":"#);
    match id_raw {
        Some(id) if !id.is_empty() => json_out.push_bytes(id),
        _ => json_out.push_str("null"),
    }
    json_out.push_str(r#","result":{"content":[{"type":"text","text":""#);
    json_out.push_json_escaped(result_bytes);
    json_out.push_str(r#""}],"isError":"#);
    json_out.push_str(if ok { "false" } else { "true" });
    json_out.push_str("}}");
}

#[no_mangle]
pub unsafe extern "C" fn McpHandleHttpRequest(
    req_ptr: *const McpHttpRequest,
    ops_ptr: *const McpBackendOps,
    resp_buf_ptr: *mut u8,
    resp_cap: usize,
) -> usize {
    if req_ptr.is_null() || resp_buf_ptr.is_null() || resp_cap == 0 {
        return 0;
    }
    let req = &*req_ptr;
    let ops = if ops_ptr.is_null() {
        None
    } else {
        Some(&*ops_ptr)
    };
    let resp_buf = slice::from_raw_parts_mut(resp_buf_ptr, resp_cap);

    let method = cstr_array_bytes(&req.method);
    let path = cstr_array_bytes(&req.path);

    if method == b"OPTIONS" {
        return write_http_response(resp_buf, 204, "No Content", None, None, &[]);
    }

    if method == b"GET" && (path == b"/health" || path == b"/") {
        let health = concat!(
            r#"{"status":"ok","service":"edk2-rk3576-mcp-rs","version":"0.4.0-rust","implementation":"rust-no_std","protocolVersion":"2025-03-26","endpoint":"/mcp"}"#
        );
        return write_http_response(
            resp_buf,
            200,
            "OK",
            Some("application/json"),
            None,
            health.as_bytes(),
        );
    }

    if path != b"/mcp" {
        let body = br#"{"error":"Not Found; use POST /mcp or GET /health"}"#;
        return write_http_response(
            resp_buf,
            404,
            "Not Found",
            Some("application/json"),
            None,
            body,
        );
    }

    if method != b"POST" {
        let body = br#"{"error":"Method Not Allowed; use POST /mcp"}"#;
        return write_http_response(
            resp_buf,
            405,
            "Method Not Allowed",
            Some("application/json"),
            None,
            body,
        );
    }

    let body = if req.body.is_null() || req.body_len == 0 {
        &[][..]
    } else {
        slice::from_raw_parts(req.body, req.body_len)
    };

    let json_storage = &mut *core::ptr::addr_of_mut!(JSON_OUT_STORAGE);
    let mut json_out = StrBufWriter::new(json_storage);

    let mut rpc_method_buf = [0u8; 64];
    if !json_extract_string(body, b"method", &mut rpc_method_buf) {
        write_jsonrpc_error(
            &mut json_out,
            None,
            -32700,
            "Invalid JSON-RPC request: missing method",
        );
        return write_http_response(
            resp_buf,
            400,
            "Bad Request",
            Some("application/json"),
            None,
            json_out.as_bytes(),
        );
    }

    let rpc_method = cstr_array_bytes(&rpc_method_buf);
    let id_raw = json_extract_raw(body, b"id");
    let params = json_extract_raw(body, b"params");

    if rpc_method == b"notifications/initialized" {
        notify_activity(ops, &rpc_method_buf, b"\0");
        return write_http_response(
            resp_buf,
            202,
            "Accepted",
            None,
            Some(MCP_DEFAULT_SESSION_ID),
            &[],
        );
    }

    if rpc_method == b"initialize" {
        notify_activity(ops, &rpc_method_buf, b"\0");
        json_out.push_str(r#"{"jsonrpc":"2.0","id":"#);
        match id_raw {
            Some(id) if !id.is_empty() => json_out.push_bytes(id),
            _ => json_out.push_str("null"),
        }
        json_out.push_str(concat!(
            r#","result":{"protocolVersion":"2025-03-26","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"edk2-rk3576-mcp-rs","version":"0.4.0-rust"}}}"#
        ));
        return write_http_response(
            resp_buf,
            200,
            "OK",
            Some("application/json"),
            Some(MCP_DEFAULT_SESSION_ID),
            json_out.as_bytes(),
        );
    }

    if rpc_method == b"ping" {
        notify_activity(ops, &rpc_method_buf, b"\0");
        json_out.push_str(r#"{"jsonrpc":"2.0","id":"#);
        match id_raw {
            Some(id) if !id.is_empty() => json_out.push_bytes(id),
            _ => json_out.push_str("null"),
        }
        json_out.push_str(r#","result":{}}"#);
        return write_http_response(
            resp_buf,
            200,
            "OK",
            Some("application/json"),
            Some(MCP_DEFAULT_SESSION_ID),
            json_out.as_bytes(),
        );
    }

    if rpc_method == b"tools/list" {
        notify_activity(ops, &rpc_method_buf, b"\0");
        json_out.push_str(r#"{"jsonrpc":"2.0","id":"#);
        match id_raw {
            Some(id) if !id.is_empty() => json_out.push_bytes(id),
            _ => json_out.push_str("null"),
        }
        json_out.push_str(r#","result":"#);
        json_out.push_str(TOOLS_LIST_JSON);
        json_out.push_byte(b'}');
        return write_http_response(
            resp_buf,
            200,
            "OK",
            Some("application/json"),
            Some(MCP_DEFAULT_SESSION_ID),
            json_out.as_bytes(),
        );
    }

    if rpc_method == b"tools/call" {
        match params {
            None => write_jsonrpc_error(&mut json_out, id_raw, -32602, "tools/call missing params"),
            Some(p) => dispatch_tool_call(p, id_raw, ops, &mut json_out),
        }
        return write_http_response(
            resp_buf,
            200,
            "OK",
            Some("application/json"),
            Some(MCP_DEFAULT_SESSION_ID),
            json_out.as_bytes(),
        );
    }

    write_jsonrpc_error(&mut json_out, id_raw, -32601, "Method not found");
    write_http_response(
        resp_buf,
        200,
        "OK",
        Some("application/json"),
        Some(MCP_DEFAULT_SESSION_ID),
        json_out.as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn mock_sys_info(_ctx: *mut c_void, out: *mut McpStrBuf) -> bool {
        unsafe {
            McpBufAppendStr(out, b"{\"board\":\"DShanPi A1\",\"lang\":\"\xe7\xae\x80\xe4\xbd\x93\xe4\xb8\xad\xe6\x96\x87\"}\0".as_ptr());
        }
        true
    }

    #[test]
    fn test_http_health_and_initialize_and_tools_list() {
        let mut req: McpHttpRequest = unsafe { core::mem::zeroed() };
        let raw = b"GET /health HTTP/1.1\r\nHost: 192.168.8.174:8765\r\n\r\n";
        let st = unsafe { McpHttpParseRequest(raw.as_ptr(), raw.len(), &mut req) };
        assert_eq!(st, McpHttpParseState::Ready);

        let mut resp = [0u8; 8192];
        let n = unsafe { McpHandleHttpRequest(&req, core::ptr::null(), resp.as_mut_ptr(), resp.len()) };
        let resp_str = core::str::from_utf8(&resp[..n]).unwrap();
        assert!(resp_str.contains("200 OK"));
        assert!(resp_str.contains("rust-no_std"));

        let body = br#"{"jsonrpc":"2.0","id":7,"method":"tools/list"}"#;
        let http_req = format!(
            "POST /mcp HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            core::str::from_utf8(body).unwrap()
        );
        let st2 = unsafe { McpHttpParseRequest(http_req.as_ptr(), http_req.len(), &mut req) };
        assert_eq!(st2, McpHttpParseState::Ready);
        let mut resp2 = [0u8; 32768];
        let n2 = unsafe { McpHandleHttpRequest(&req, core::ptr::null(), resp2.as_mut_ptr(), resp2.len()) };
        let s2 = core::str::from_utf8(&resp2[..n2]).unwrap();
        assert!(s2.contains("uefi_get_system_info"));
        assert!(s2.contains("uefi_add_boot_option"));
        assert!(s2.contains("uefi_set_hii_value"));
    }

    #[test]
    fn test_tool_call_with_utf8_and_mock_ops() {
        let mut ops: McpBackendOps = unsafe { core::mem::zeroed() };
        ops.get_system_info = Some(mock_sys_info);

        let body = br#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"uefi_get_system_info","arguments":{}}}"#;
        let http_req = format!(
            "POST /mcp HTTP/1.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            core::str::from_utf8(body).unwrap()
        );
        let mut req: McpHttpRequest = unsafe { core::mem::zeroed() };
        assert_eq!(
            unsafe { McpHttpParseRequest(http_req.as_ptr(), http_req.len(), &mut req) },
            McpHttpParseState::Ready
        );
        let mut resp = [0u8; 8192];
        let n = unsafe { McpHandleHttpRequest(&req, &ops, resp.as_mut_ptr(), resp.len()) };
        let s = core::str::from_utf8(&resp[..n]).unwrap();
        assert!(s.contains("\"isError\":false"));
        assert!(s.contains("简体中文"));
    }
}
