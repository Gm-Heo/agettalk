//! The plain parts of the UI Automation answers (no COM): role names, states, rectangles, node
//! references and their cache, and fitting page text and links into the protocol's limits.

use std::collections::VecDeque;

use bridge_vm::guest_proto::{
    Link, MAX_LABEL_BYTES, MAX_PAGE_TEXT, MAX_PATH_BYTES, MAX_TREE_NODES, Rect,
};

use crate::sys::cut;

/// The role of a UI Automation control type id (`UIA_*ControlTypeId`, 50000..=50040).
pub fn role(control_type: i32) -> &'static str {
    const ROLES: [&str; 41] = [
        "button",
        "calendar",
        "checkBox",
        "comboBox",
        "edit",
        "hyperlink",
        "image",
        "listItem",
        "list",
        "menu",
        "menuBar",
        "menuItem",
        "progressBar",
        "radioButton",
        "scrollBar",
        "slider",
        "spinner",
        "statusBar",
        "tab",
        "tabItem",
        "text",
        "toolBar",
        "toolTip",
        "tree",
        "treeItem",
        "custom",
        "group",
        "thumb",
        "dataGrid",
        "dataItem",
        "document",
        "splitButton",
        "window",
        "pane",
        "header",
        "headerItem",
        "table",
        "titleBar",
        "separator",
        "semanticZoom",
        "appBar",
    ];
    usize::try_from(control_type - 50000)
        .ok()
        .and_then(|i| ROLES.get(i).copied())
        .unwrap_or("unknown")
}

/// What a node's states are made of (the cached properties of one element).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Flags {
    pub enabled: bool,
    pub focused: bool,
    pub offscreen: bool,
    pub password: bool,
    /// `ToggleState`: 0 off, 1 on, 2 indeterminate (the toggle pattern only).
    pub toggle: Option<i32>,
    /// `ExpandCollapseState`: 0 collapsed, 1 expanded, 2 partially, 3 leaf.
    pub expand: Option<i32>,
    /// The selection item pattern only.
    pub selected: Option<bool>,
    /// The value pattern only.
    pub read_only: Option<bool>,
}

/// The node's `states` (at most 8, well within the protocol's 16).
pub fn states(f: &Flags) -> Vec<String> {
    let mut s: Vec<&str> = Vec::new();
    if f.focused {
        s.push("focused");
    }
    if !f.enabled {
        s.push("disabled");
    }
    if f.offscreen {
        s.push("offscreen");
    }
    if f.password {
        s.push("password");
    }
    match f.toggle {
        Some(0) => s.push("unchecked"),
        Some(1) => s.push("checked"),
        Some(2) => s.push("mixed"),
        _ => {}
    }
    match f.expand {
        Some(0) => s.push("collapsed"),
        Some(1) => s.push("expanded"),
        Some(2) => s.push("partiallyExpanded"),
        _ => {}
    }
    if f.selected == Some(true) {
        s.push("selected");
    }
    if f.read_only == Some(true) {
        s.push("readOnly");
    }
    s.into_iter().map(str::to_owned).collect()
}

/// A rectangle from its edges; `None` if it is empty (an element with no place on the screen).
pub fn rect(left: i32, top: i32, right: i32, bottom: i32) -> Option<Rect> {
    let w = u32::try_from(i64::from(right) - i64::from(left)).ok()?;
    let h = u32::try_from(i64::from(bottom) - i64::from(top)).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    Some(Rect {
        x: left,
        y: top,
        w,
        h,
    })
}

/// A short text of an answer (a name, a value, a title), cut to the protocol's limit.
pub fn label(s: String) -> String {
    cut(s, MAX_LABEL_BYTES)
}

/// The reference of the `i`-th node of a tree (`e1` is the window itself).
pub fn node_ref(i: usize) -> String {
    format!("e{}", i + 1)
}

/// The index of a reference (checked by the protocol already: `e` and 1 to 6 digits).
pub fn ref_index(r: &str) -> Option<usize> {
    r.strip_prefix('e')?
        .parse::<usize>()
        .ok()?
        .checked_sub(1)
        .filter(|&i| i < MAX_TREE_NODES)
}

/// Why a reference does not name an element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefMiss {
    /// No tree of this window is held (never taken, or forgotten).
    NoTree,
    /// The window's latest tree has no such node.
    NoNode,
}

/// The elements of the latest tree of the last few windows (`T` is the element).
pub struct RefCache<T> {
    max_windows: usize,
    /// Oldest first.
    trees: VecDeque<(u64, Vec<T>)>,
}

impl<T> RefCache<T> {
    pub fn new(max_windows: usize) -> Self {
        RefCache {
            max_windows: max_windows.max(1),
            trees: VecDeque::new(),
        }
    }

    /// The window's new tree replaces its earlier one (whose references end now).
    pub fn put(&mut self, window: u64, elems: Vec<T>) {
        self.forget(window);
        if self.trees.len() >= self.max_windows {
            self.trees.pop_front();
        }
        self.trees.push_back((window, elems));
    }

    pub fn forget(&mut self, window: u64) {
        self.trees.retain(|(w, _)| *w != window);
    }

    pub fn get(&self, window: u64, r: &str) -> Result<&T, RefMiss> {
        let (_, elems) = self
            .trees
            .iter()
            .find(|(w, _)| *w == window)
            .ok_or(RefMiss::NoTree)?;
        ref_index(r)
            .and_then(|i| elems.get(i))
            .ok_or(RefMiss::NoNode)
    }
}

/// UTF-16 units of page text to ask for: one more than the answer can hold, to tell that it was
/// cut.
pub const PAGE_TEXT_ASK: i32 = MAX_PAGE_TEXT as i32 + 1;

/// The page text as answered: at most [`MAX_PAGE_TEXT`] bytes, and whether it was cut. `units` is
/// the length of what the page gave (UTF-16 units) for asking [`PAGE_TEXT_ASK`].
pub fn page_text(text: String, units: usize) -> (String, bool) {
    let asked_all = units >= PAGE_TEXT_ASK as usize;
    let long = text.len() > MAX_PAGE_TEXT;
    (cut(text, MAX_PAGE_TEXT), asked_all || long)
}

/// A link as answered, or `None` if its address is too long to give whole.
pub fn link(name: String, url: String) -> Option<Link> {
    if url.len() > MAX_PATH_BYTES {
        return None;
    }
    Some(Link {
        name: label(name.trim().to_owned()),
        url,
    })
}

/// A page's address, or `None` if it is too long to give whole (or empty).
pub fn page_url(url: String) -> Option<String> {
    (!url.is_empty() && url.len() <= MAX_PATH_BYTES).then_some(url)
}
