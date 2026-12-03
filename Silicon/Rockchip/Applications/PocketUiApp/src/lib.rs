//! PocketJS UEFI Control Center — core UI tree & rendering logic.
//!
//! Built directly on `pocketjs-core` (retained node tree + Taffy flexbox
//! layout + DrawList emission) and `pocket-raster` (`render_scaled_argb`
//! producing UEFI GOP BGRA8888 pixels).

#![no_std]

extern crate alloc;

pub mod ffi;
pub mod font;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use pocket_spec::{prop, Align, FlexDir, Justify, NodeType, ROOT_ID, SIZE_FULL};
use pocketjs_core::Ui;

/// Color helper: converts 0xRRGGBB + alpha to PocketJS ABGR u32 (0xAABBGGRR).
#[inline]
pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> u32 {
    ((a as u32) << 24) | ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tab {
    Overview = 0,
    Boot = 1,
    Mcp = 2,
    Settings = 3,
}

impl Tab {
    pub const ALL: [Tab; 4] = [Tab::Overview, Tab::Boot, Tab::Mcp, Tab::Settings];

    pub fn label(self) -> &'static str {
        match self {
            Tab::Overview => "1. Overview",
            Tab::Boot => "2. Boot Manager",
            Tab::Mcp => "3. MCP Agent",
            Tab::Settings => "4. HII / Setup",
        }
    }

    pub fn next(self) -> Tab {
        Tab::ALL[((self as usize) + 1) % Tab::ALL.len()]
    }

    pub fn prev(self) -> Tab {
        Tab::ALL[((self as usize) + Tab::ALL.len() - 1) % Tab::ALL.len()]
    }
}

#[derive(Clone, Debug)]
pub struct BootEntryInfo {
    pub number: u16,
    pub label: String,
    pub is_next: bool,
}

#[derive(Clone, Debug)]
pub struct McpUiSnapshot {
    pub available: bool,
    pub enabled: bool,
    pub listening: bool,
    pub has_ip: bool,
    pub ip: [u8; 4],
    pub port: u16,
    pub total_requests: u64,
    pub total_tool_calls: u64,
    pub last_method: String,
    pub last_tool: String,
    pub status_message: String,
}

impl Default for McpUiSnapshot {
    fn default() -> Self {
        Self {
            available: false,
            enabled: false,
            listening: false,
            has_ip: false,
            ip: [0; 4],
            port: 8765,
            total_requests: 0,
            total_tool_calls: 0,
            last_method: String::new(),
            last_tool: String::new(),
            status_message: String::from("McpServerDxe not detected"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct DashboardState {
    pub board_name: String,
    pub firmware_ver: String,
    pub rtc_text: String,
    pub active_tab: Tab,
    pub selected_row: usize,
    pub boot_entries: Vec<BootEntryInfo>,
    pub mcp: McpUiSnapshot,
    pub banner_msg: String,
}

impl Default for DashboardState {
    fn default() -> Self {
        Self {
            board_name: String::from("100ASK DShanPi A1 (RK3576)"),
            firmware_ver: String::from("EDK2 UEFI + PocketJS + MCP"),
            rtc_text: String::from("UTC --:--:--"),
            active_tab: Tab::Overview,
            selected_row: 0,
            boot_entries: Vec::new(),
            mcp: McpUiSnapshot::default(),
            banner_msg: String::from("Arrows/Tab: Navigate | Enter: Action | R: Restart MCP | Esc: Exit to Setup"),
        }
    }
}

/// Interactive PocketJS UEFI dashboard backed by `pocketjs_core::Ui`.
pub struct PocketDashboard {
    ui: Ui,
    logical_w: u32,
    logical_h: u32,
    root_children: Vec<i32>,
}

static BODY_FONT_DCFA: &[u8] = include_bytes!("../assets/body_font.dcfa");
static TITLE_FONT_DCFA: &[u8] = include_bytes!("../assets/title_font.dcfa");

impl PocketDashboard {
    pub fn new(logical_w: u32, logical_h: u32) -> Self {
        let mut ui = Ui::new();
        ui.set_viewport(logical_w as f32, logical_h as f32);

        ui.load_font_atlas(BODY_FONT_DCFA);
        ui.load_font_atlas(TITLE_FONT_DCFA);

        Self {
            ui,
            logical_w,
            logical_h,
            root_children: Vec::new(),
        }
    }

    pub fn logical_size(&self) -> (u32, u32) {
        (self.logical_w, self.logical_h)
    }

    fn clear_tree(&mut self) {
        for id in self.root_children.drain(..) {
            self.ui.destroy_node(id);
        }
    }

    fn add_view(&mut self, parent: i32) -> i32 {
        let id = self.ui.create_node(NodeType::View as u8);
        self.ui.insert_before(parent, id, 0);
        if parent == ROOT_ID {
            self.root_children.push(id);
        }
        id
    }

    fn add_text(&mut self, parent: i32, text: &str, color: u32, font_slot: u8) -> i32 {
        let id = self.ui.create_node(NodeType::Text as u8);
        self.ui.insert_before(parent, id, 0);
        self.ui.set_prop(id, prop::TEXT_COLOR, color as f64);
        self.ui.set_prop(id, prop::FONT_SLOT, font_slot as f64);
        self.ui.set_text(id, text);
        id
    }

    fn set_pad(&mut self, id: i32, v: f32, h: f32) {
        self.ui.set_prop(id, prop::PADDING_T, v as f64);
        self.ui.set_prop(id, prop::PADDING_B, v as f64);
        self.ui.set_prop(id, prop::PADDING_L, h as f64);
        self.ui.set_prop(id, prop::PADDING_R, h as f64);
    }

    /// Rebuild the PocketJS retained node tree for `state` and rasterize into
    /// a BGRA8888 pixel buffer (`logical_w * scale * logical_h * scale * 4` bytes).
    pub fn render_argb(&mut self, state: &DashboardState, fb: &mut [u8], scale: u32) {
        self.rebuild_tree(state);
        self.ui.tick();
        let draw_list = self.ui.draw();
        let words: Vec<u32> = draw_list.words.clone();
        pocket_raster::render_scaled_argb(&self.ui, &words, fb, scale);
    }

    fn rebuild_tree(&mut self, state: &DashboardState) {
        self.clear_tree();

        // Palette (modern slate dark theme)
        let c_bg = rgba(13, 17, 23, 255);
        let c_panel = rgba(22, 27, 34, 255);
        let c_card = rgba(30, 36, 46, 255);
        let c_border = rgba(48, 54, 61, 255);
        let c_accent = rgba(56, 139, 253, 255);
        let c_green = rgba(63, 185, 80, 255);
        let c_amber = rgba(210, 153, 34, 255);
        let c_text = rgba(230, 237, 243, 255);
        let c_muted = rgba(139, 148, 158, 255);

        // Root shell
        let shell = self.add_view(ROOT_ID);
        self.ui.set_prop(shell, prop::WIDTH, SIZE_FULL as f64);
        self.ui.set_prop(shell, prop::HEIGHT, SIZE_FULL as f64);
        self.ui.set_prop(shell, prop::FLEX_DIR, FlexDir::Col as u8 as f64);
        self.ui.set_prop(shell, prop::BG_COLOR, c_bg as f64);
        self.set_pad(shell, 12.0, 16.0);
        self.ui.set_prop(shell, prop::GAP, 10.0);

        // Header bar
        let header = self.add_view(shell);
        self.ui.set_prop(header, prop::WIDTH, SIZE_FULL as f64);
        self.ui.set_prop(header, prop::FLEX_DIR, FlexDir::Row as u8 as f64);
        self.ui.set_prop(header, prop::JUSTIFY, Justify::Between as u8 as f64);
        self.ui.set_prop(header, prop::ALIGN, Align::Center as u8 as f64);
        self.ui.set_prop(header, prop::BG_COLOR, c_panel as f64);
        self.ui.set_prop(header, prop::BORDER_COLOR, c_border as f64);
        self.ui.set_prop(header, prop::BORDER_WIDTH, 1.0);
        self.ui.set_prop(header, prop::RADIUS, 6.0);
        self.set_pad(header, 10.0, 14.0);

        let title_col = self.add_view(header);
        self.ui.set_prop(title_col, prop::FLEX_DIR, FlexDir::Col as u8 as f64);
        self.ui.set_prop(title_col, prop::GAP, 3.0);
        self.add_text(title_col, &state.board_name, c_text, 1);
        let sub = format!("{}  |  {}", state.firmware_ver, state.rtc_text);
        self.add_text(title_col, &sub, c_muted, 0);

        // MCP status pill
        let badge = self.add_view(header);
        self.ui.set_prop(badge, prop::RADIUS, 4.0);
        self.set_pad(badge, 5.0, 10.0);
        let (badge_bg, badge_txt) = if state.mcp.listening && state.mcp.has_ip {
            (
                rgba(20, 61, 34, 255),
                format!(
                    "MCP ONLINE http://{}.{}.{}.{}:{}/mcp",
                    state.mcp.ip[0], state.mcp.ip[1], state.mcp.ip[2], state.mcp.ip[3], state.mcp.port
                ),
            )
        } else if state.mcp.enabled {
            (rgba(66, 48, 12, 255), String::from("MCP WAITING FOR IP"))
        } else {
            (rgba(55, 30, 30, 255), String::from("MCP STOPPED"))
        };
        let badge_fg = if state.mcp.listening && state.mcp.has_ip {
            c_green
        } else {
            c_amber
        };
        self.ui.set_prop(badge, prop::BG_COLOR, badge_bg as f64);
        self.add_text(badge, &badge_txt, badge_fg, 0);

        // Tab bar
        let tab_bar = self.add_view(shell);
        self.ui.set_prop(tab_bar, prop::WIDTH, SIZE_FULL as f64);
        self.ui.set_prop(tab_bar, prop::FLEX_DIR, FlexDir::Row as u8 as f64);
        self.ui.set_prop(tab_bar, prop::GAP, 8.0);
        for tab in Tab::ALL {
            let btn = self.add_view(tab_bar);
            let active = tab == state.active_tab;
            self.ui.set_prop(
                btn,
                prop::BG_COLOR,
                (if active { c_accent } else { c_panel }) as f64,
            );
            self.ui.set_prop(btn, prop::RADIUS, 5.0);
            self.set_pad(btn, 6.0, 12.0);
            self.add_text(btn, tab.label(), if active { c_text } else { c_muted }, 0);
        }

        // Main content panel
        let body = self.add_view(shell);
        self.ui.set_prop(body, prop::WIDTH, SIZE_FULL as f64);
        self.ui.set_prop(body, prop::GROW, 1.0);
        self.ui.set_prop(body, prop::FLEX_DIR, FlexDir::Col as u8 as f64);
        self.ui.set_prop(body, prop::BG_COLOR, c_panel as f64);
        self.ui.set_prop(body, prop::BORDER_COLOR, c_border as f64);
        self.ui.set_prop(body, prop::BORDER_WIDTH, 1.0);
        self.ui.set_prop(body, prop::RADIUS, 6.0);
        self.set_pad(body, 12.0, 14.0);
        self.ui.set_prop(body, prop::GAP, 8.0);

        match state.active_tab {
            Tab::Overview => {
                self.add_text(body, "System & Firmware Overview", c_text, 1);
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_text,
                    "Platform",
                    &state.board_name,
                );
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_text,
                    "UI Engine",
                    "PocketJS core (no_std Rust + Taffy Flexbox + Software ARGB8888 Rasterizer)",
                );
                let mcp_line = format!(
                    "{} | Requests: {} | Tool calls: {}",
                    state.mcp.status_message, state.mcp.total_requests, state.mcp.total_tool_calls
                );
                self.add_info_card(body, c_card, c_muted, c_green, "MCP Server", &mcp_line);
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_text,
                    "Classic Setup Fallback",
                    "Press Esc at any time to return to standard EDK2 HII Setup (UiApp)",
                );
            }
            Tab::Boot => {
                self.add_text(body, "UEFI Boot Manager (Up/Down + Enter to set BootNext)", c_text, 1);
                if state.boot_entries.is_empty() {
                    self.add_text(body, "No Boot#### entries discovered yet.", c_muted, 0);
                } else {
                    for (idx, entry) in state.boot_entries.iter().take(8).enumerate() {
                        let row = self.add_view(body);
                        let sel = idx == state.selected_row;
                        self.ui.set_prop(row, prop::WIDTH, SIZE_FULL as f64);
                        self.ui.set_prop(
                            row,
                            prop::BG_COLOR,
                            (if sel { rgba(31, 61, 102, 255) } else { c_card }) as f64,
                        );
                        self.ui.set_prop(row, prop::RADIUS, 4.0);
                        self.set_pad(row, 6.0, 10.0);
                        let marker = if sel { ">" } else { " " };
                        let next_tag = if entry.is_next { " [BootNext]" } else { "" };
                        let line = format!(
                            "{} Boot{:04X}: {}{}",
                            marker, entry.number, entry.label, next_tag
                        );
                        self.add_text(row, &line, if sel { c_text } else { c_muted }, 0);
                    }
                }
            }
            Tab::Mcp => {
                self.add_text(body, "MCP Streamable HTTP Server (Agent Network Control)", c_text, 1);
                let endpoint = if state.mcp.has_ip {
                    format!(
                        "http://{}.{}.{}.{}:{}/mcp",
                        state.mcp.ip[0], state.mcp.ip[1], state.mcp.ip[2], state.mcp.ip[3], state.mcp.port
                    )
                } else {
                    format!("(waiting for IPv4 DHCP/static) port {}", state.mcp.port)
                };
                self.add_info_card(body, c_card, c_muted, c_green, "Endpoint", &endpoint);
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_text,
                    "Status",
                    &state.mcp.status_message,
                );
                let telemetry = format!(
                    "Total RPCs: {} | Tool Calls: {} | Last Method: {} | Last Tool: {}",
                    state.mcp.total_requests,
                    state.mcp.total_tool_calls,
                    if state.mcp.last_method.is_empty() { "-" } else { &state.mcp.last_method },
                    if state.mcp.last_tool.is_empty() { "-" } else { &state.mcp.last_tool },
                );
                self.add_info_card(body, c_card, c_muted, c_text, "Telemetry", &telemetry);
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_muted,
                    "Exposed MCP Tools",
                    "uefi_get_system_info, uefi_list_boot_options, uefi_set_boot_next\nuefi_list_variables, uefi_get/set_variable, uefi_list/get/set_hii_config",
                );
                self.add_text(
                    body,
                    "Press [Space] to Toggle Enable/Disable  |  Press [R] to Restart TCP4 Listener",
                    c_amber,
                    0,
                );
            }
            Tab::Settings => {
                self.add_text(body, "HII Firmware Settings & Fallback", c_text, 1);
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_text,
                    "Remote Configuration",
                    "Agents can inspect & edit HII settings via uefi_list_hii_settings / uefi_get_hii_config / uefi_set_hii_config.",
                );
                self.add_info_card(
                    body,
                    c_card,
                    c_muted,
                    c_text,
                    "Classic HII Setup",
                    "Press [Esc] to exit PocketJS Control Center and enter standard EDK2 UiApp Setup.",
                );
            }
        }

        // Footer bar
        let footer = self.add_view(shell);
        self.ui.set_prop(footer, prop::WIDTH, SIZE_FULL as f64);
        self.ui.set_prop(footer, prop::BG_COLOR, c_panel as f64);
        self.ui.set_prop(footer, prop::RADIUS, 4.0);
        self.set_pad(footer, 5.0, 10.0);
        self.add_text(footer, &state.banner_msg, c_muted, 0);
    }

    fn add_info_card(
        &mut self,
        parent: i32,
        bg: u32,
        label_color: u32,
        val_color: u32,
        label: &str,
        value: &str,
    ) {
        let card = self.add_view(parent);
        self.ui.set_prop(card, prop::WIDTH, SIZE_FULL as f64);
        self.ui.set_prop(card, prop::FLEX_DIR, FlexDir::Col as u8 as f64);
        self.ui.set_prop(card, prop::BG_COLOR, bg as f64);
        self.ui.set_prop(card, prop::RADIUS, 4.0);
        self.set_pad(card, 6.0, 10.0);
        self.ui.set_prop(card, prop::GAP, 2.0);
        self.add_text(card, label, label_color, 0);
        self.add_text(card, value, val_color, 0);
    }
}

/// Convert a NUL-terminated ASCII C byte array into a Rust `String`.
pub fn cstr_bytes_to_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let mut s = String::with_capacity(end);
    for &b in &bytes[..end] {
        if (0x20..=0x7E).contains(&b) {
            s.push(b as char);
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;
    use alloc::vec;

    #[test]
    fn renders_all_tabs_to_non_empty_argb_framebuffer() {
        let mut dash = PocketDashboard::new(640, 360);
        let mut fb = vec![0u8; 640 * 360 * 4];
        let mut state = DashboardState::default();
        state.mcp.available = true;
        state.mcp.enabled = true;
        state.mcp.listening = true;
        state.mcp.has_ip = true;
        state.mcp.ip = [192, 168, 1, 100];
        state.mcp.status_message = "Listening on http://192.168.1.100:8765/mcp".to_string();
        state.boot_entries.push(BootEntryInfo {
            number: 1,
            label: "Fedora Linux".to_string(),
            is_next: true,
        });

        for tab in Tab::ALL {
            state.active_tab = tab;
            dash.render_argb(&state, &mut fb, 1);
            let non_zero = fb.iter().filter(|&&b| b != 0).count();
            assert!(non_zero > 1000, "tab {:?} rendered too few pixels", tab);
        }
    }
}
