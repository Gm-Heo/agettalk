//! The Windows notification-area icon: thin, the decisions are in `tray/mod.rs`.
//!
//! The icon's hidden window belongs to the UI thread, whose winit loop pumps its messages. The
//! icon's and the menu's events are handled there too: they only go into a channel and wake
//! egui, so that a hidden window reacts at once.

use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};

use admin_view::actions::ConnState;
use admin_view::status::LockLine;
use eframe::egui;
use tray_icon::menu::{Menu, MenuEvent, MenuItem as OsMenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use super::{Input, MenuItem, TrayState, paint};
use crate::fonts::Lang;

/// 32 px, made once from the repository's `icon.png`. See `assets/README.md`.
const TRAY_PNG: &[u8] = include_bytes!("../../assets/tray-32.png");

pub struct Tray {
    icon: TrayIcon,
    inputs: Receiver<Input>,
    base: Vec<u8>,
    size: u32,
    lang: Lang,
    /// What the icon was last asked to show.
    shown: TrayState,
}

impl Tray {
    pub fn new(ctx: &egui::Context, lang: Lang) -> Result<Tray, String> {
        let base = eframe::icon_data::from_png_bytes(TRAY_PNG).map_err(|e| e.to_string())?;
        if base.width != base.height || base.rgba.len() != (base.width * base.height * 4) as usize {
            return Err("the tray picture isn't square RGBA".to_owned());
        }
        let size = base.width;

        let menu = Menu::new();
        for item in MenuItem::ALL {
            if item == MenuItem::Quit {
                menu.append(&PredefinedMenuItem::separator())
                    .map_err(|e| e.to_string())?;
            }
            menu.append(&OsMenuItem::with_id(
                item.id(),
                item.label(lang),
                true,
                None,
            ))
            .map_err(|e| e.to_string())?;
        }

        // Both handlers run on the UI thread, inside the icon's window procedure.
        let (tx, inputs) = mpsc::channel();
        let menu_tx = tx.clone();
        let menu_ctx = ctx.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            if let Some(item) = MenuItem::from_id(&event.id.0) {
                let _ = menu_tx.send(Input::Menu(item));
                menu_ctx.request_repaint();
            }
        })));
        let icon_ctx = ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            let input = match event {
                TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                }
                | TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                } => Input::LeftClick,
                _ => return,
            };
            let _ = tx.send(input);
            icon_ctx.request_repaint();
        }));

        // Until the first state is read: not connected.
        let state = TrayState::new(ConnState::DisconnectedOrStale, &LockLine::Unknown, None);
        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_menu_on_right_click(true)
            .with_tooltip(state.tooltip(lang))
            .with_icon(picture(&base.rgba, size, state)?)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Tray {
            icon,
            inputs,
            base: base.rgba,
            size,
            lang,
            shown: state,
        })
    }

    /// The clicks and menu choices since the last call.
    pub fn drain(&self) -> Vec<Input> {
        self.inputs.try_iter().collect()
    }

    /// Shows `state`, only when it differs from what is shown.
    pub fn show(&mut self, state: TrayState) {
        if self.shown == state {
            return;
        }
        let icon = picture(&self.base, self.size, state);
        let shown = icon.and_then(|icon| {
            self.icon.set_icon(Some(icon)).map_err(|e| e.to_string())?;
            self.icon
                .set_tooltip(Some(state.tooltip(self.lang)))
                .map_err(|e| e.to_string())
        });
        // Not again every frame: the next change of state tries again.
        if let Err(e) = shown {
            eprintln!("agettalk-desktop: the notification-area icon wasn't updated: {e}");
        }
        self.shown = state;
    }
}

fn picture(base: &[u8], size: u32, state: TrayState) -> Result<Icon, String> {
    Icon::from_rgba(paint(base, size, state), size, size).map_err(|e| e.to_string())
}
