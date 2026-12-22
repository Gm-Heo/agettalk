//! `ui.tree`, `ui.act`, `page.read` and `cred.fill` (its checks and its typing, together) with
//! UI Automation (COM, `CUIAutomation8`). A password field's value is never read. Everything here
//! runs on the UI Automation worker ([`crate::ui::offload`]), a multithreaded apartment of its
//! own; the serving thread only waits for it, a bounded time.
//!
//! - Each cross-process call is held to [`TRANSACTION_TIMEOUT_MS`] (`IUIAutomation2`), and a tree
//!   walk stops at [`TREE_BUDGET`] (answered `truncated`); the worker's caller gives up after its
//!   own wait whatever happens.
//! - A tree is the control view, depth first, one call per element (`*BuildCache`, so the
//!   properties come with it). Its elements are kept for `ui.act` until the next tree of the
//!   same window (the last [`MAX_CACHED_WINDOWS`] windows).
#![allow(unsafe_code)]

use std::time::{Duration, Instant};

use bridge_vm::guest_proto::{
    CredKind, FillRefusal, GuestErrorCode, GuestRequest, GuestResponse, MAX_PAGE_LINKS,
    MAX_TREE_NODES, Page, PageMode, Secret, UiAction, UiNode, UiTree,
};
use windows::Win32::Foundation::{E_ACCESSDENIED, HWND};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_DISABLE_OLE1DDE, COINIT_MULTITHREADED, CoCreateInstance,
    CoInitializeEx,
};
use windows::Win32::System::Variant::{VARIANT, VT_I4};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, CUIAutomation8, IUIAutomation, IUIAutomation2, IUIAutomationCacheRequest,
    IUIAutomationElement, IUIAutomationExpandCollapsePattern, IUIAutomationInvokePattern,
    IUIAutomationLegacyIAccessiblePattern, IUIAutomationScrollItemPattern,
    IUIAutomationSelectionItemPattern, IUIAutomationTextPattern, IUIAutomationTogglePattern,
    IUIAutomationTreeWalker, IUIAutomationValuePattern, TreeScope_Descendants,
    UIA_BoundingRectanglePropertyId, UIA_CONTROLTYPE_ID, UIA_ControlTypePropertyId,
    UIA_DocumentControlTypeId, UIA_E_ELEMENTNOTAVAILABLE, UIA_E_ELEMENTNOTENABLED, UIA_E_TIMEOUT,
    UIA_ExpandCollapseExpandCollapseStatePropertyId, UIA_ExpandCollapsePatternId,
    UIA_HasKeyboardFocusPropertyId, UIA_HyperlinkControlTypeId, UIA_InvokePatternId,
    UIA_IsEnabledPropertyId, UIA_IsOffscreenPropertyId, UIA_IsPasswordPropertyId,
    UIA_LegacyIAccessiblePatternId, UIA_NamePropertyId, UIA_PATTERN_ID, UIA_PROPERTY_ID,
    UIA_ScrollItemPatternId, UIA_SelectionItemIsSelectedPropertyId, UIA_SelectionItemPatternId,
    UIA_TextPatternId, UIA_TogglePatternId, UIA_ToggleToggleStatePropertyId,
    UIA_ValueIsReadOnlyPropertyId, UIA_ValuePatternId, UIA_ValueValuePropertyId,
};
use windows::core::{BSTR, Interface};

use super::{toplevel, win_fault};
use crate::cred::{self, Probe};
use crate::sys::Fault;
use crate::ui::model::{self, Flags, RefCache, RefMiss};
use crate::ui::offload::{self, Handler};
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

/// The longest one cross-process UI Automation call may take.
pub const TRANSACTION_TIMEOUT_MS: u32 = 3000;
/// The longest the first contact with a window's provider may take.
pub const CONNECTION_TIMEOUT_MS: u32 = 2000;
/// A tree walk stops (truncated) once this has passed.
pub const TREE_BUDGET: Duration = Duration::from_millis(3000);
/// Windows whose latest tree is kept for `ui.act`.
pub const MAX_CACHED_WINDOWS: usize = 8;

/// The worker's handler: joins the multithreaded apartment and makes the automation object.
pub fn start() -> Result<Handler, Fault> {
    // SAFETY: no reserved pointer; this worker thread's own apartment (never left: the thread
    // ends with the process or after its handler is dropped).
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED | COINIT_DISABLE_OLE1DDE) }
        .ok()
        .map_err(|e| win_fault("UI Automation (COM)", &e))?;
    let mut uia = Uia::new()?;
    Ok(Box::new(move |req| uia.handle(req)))
}

/// The handle of a window id.
pub fn hwnd(window: u64) -> Option<HWND> {
    let v = usize::try_from(window).ok().filter(|&v| v != 0)?;
    Some(HWND(v as *mut core::ffi::c_void))
}

/// A UI Automation error as a [`Fault`].
fn uia_fault(what: &str, e: &windows::core::Error) -> Fault {
    let hr = e.code().0 as u32;
    if hr == UIA_E_ELEMENTNOTAVAILABLE {
        return Fault::new(
            GuestErrorCode::NoElement,
            format!("{what}: the element is gone; take ui.tree again"),
        );
    }
    if hr == UIA_E_TIMEOUT {
        return Fault::new(
            GuestErrorCode::Timeout,
            format!("{what}: the window did not answer in time"),
        );
    }
    if hr == UIA_E_ELEMENTNOTENABLED {
        return Fault::failed(format!("{what}: the element is disabled"));
    }
    if e.code() == E_ACCESSDENIED {
        return Fault::new(GuestErrorCode::Denied, format!("{what}: access denied"));
    }
    win_fault(what, e)
}

/// `Ok(None)` for a call that answered "nothing" (a null element or pattern).
fn opt<T>(r: windows::core::Result<T>) -> windows::core::Result<Option<T>> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.code() == windows::core::Error::empty().code() => Ok(None),
        Err(e) => Err(e),
    }
}

/// A `VT_I4` variant (nothing to free).
fn int_variant(v: i32) -> VARIANT {
    let mut var = VARIANT::default();
    // SAFETY: writing the tag and the matching member of a zeroed VARIANT.
    unsafe {
        let inner = &mut *var.Anonymous.Anonymous;
        inner.vt = VT_I4;
        inner.Anonymous.lVal = v;
    }
    var
}

const TREE_PROPS: [UIA_PROPERTY_ID; 12] = [
    UIA_ControlTypePropertyId,
    UIA_NamePropertyId,
    UIA_BoundingRectanglePropertyId,
    UIA_IsEnabledPropertyId,
    UIA_HasKeyboardFocusPropertyId,
    UIA_IsOffscreenPropertyId,
    UIA_IsPasswordPropertyId,
    UIA_ValueValuePropertyId,
    UIA_ValueIsReadOnlyPropertyId,
    UIA_ToggleToggleStatePropertyId,
    UIA_ExpandCollapseExpandCollapseStatePropertyId,
    UIA_SelectionItemIsSelectedPropertyId,
];
const TREE_PATTERNS: [UIA_PATTERN_ID; 4] = [
    UIA_ValuePatternId,
    UIA_TogglePatternId,
    UIA_ExpandCollapsePatternId,
    UIA_SelectionItemPatternId,
];

struct Uia {
    auto: IUIAutomation,
    walker: IUIAutomationTreeWalker,
    /// The properties and patterns of a tree node.
    tree_cache: IUIAutomationCacheRequest,
    /// A link's name and address.
    link_cache: IUIAutomationCacheRequest,
    refs: RefCache<IUIAutomationElement>,
}

/// One walk's state.
struct Walk {
    nodes: Vec<UiNode>,
    elems: Vec<IUIAutomationElement>,
    max_depth: u32,
    deadline: Instant,
    truncated: bool,
    /// Stop now (a limit or a failed call).
    stop: bool,
}

impl Uia {
    fn new() -> Result<Self, Fault> {
        let fault = |e: windows::core::Error| uia_fault("UI Automation", &e);
        // SAFETY: plain COM creation on this MTA thread.
        let auto: IUIAutomation =
            unsafe { CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER) }
                .or_else(|_| unsafe {
                    CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
                })
                .map_err(fault)?;
        if let Ok(a2) = auto.cast::<IUIAutomation2>() {
            // SAFETY: plain setters of a valid object. Best effort: the worker's caller bounds
            // the wait anyway.
            unsafe {
                let _ = a2.SetConnectionTimeout(CONNECTION_TIMEOUT_MS);
                let _ = a2.SetTransactionTimeout(TRANSACTION_TIMEOUT_MS);
            }
        }
        // SAFETY: valid objects; the arrays are constants.
        unsafe {
            let walker = auto.ControlViewWalker().map_err(fault)?;
            let tree_cache = auto.CreateCacheRequest().map_err(fault)?;
            for p in TREE_PROPS {
                tree_cache.AddProperty(p).map_err(fault)?;
            }
            for p in TREE_PATTERNS {
                tree_cache.AddPattern(p).map_err(fault)?;
            }
            let link_cache = auto.CreateCacheRequest().map_err(fault)?;
            link_cache.AddProperty(UIA_NamePropertyId).map_err(fault)?;
            link_cache
                .AddProperty(UIA_ValueValuePropertyId)
                .map_err(fault)?;
            link_cache.AddPattern(UIA_ValuePatternId).map_err(fault)?;
            Ok(Uia {
                auto,
                walker,
                tree_cache,
                link_cache,
                refs: RefCache::new(MAX_CACHED_WINDOWS),
            })
        }
    }

    fn handle(&mut self, req: &GuestRequest) -> GuestResponse {
        let r = match req {
            GuestRequest::UiTree { window, depth } => self.tree(*window, *depth),
            GuestRequest::UiAct {
                window,
                node,
                action,
                value,
            } => self
                .act(*window, node, *action, value.as_deref())
                .map(|()| GuestResponse::Done {}),
            GuestRequest::PageRead {
                window: Some(window),
                mode,
            } => self.page(*window, *mode),
            GuestRequest::CredFill {
                field,
                sites,
                value,
            } => self.fill(*field, sites, value),
            _ => Err(Fault::failed("internal: not a UI Automation request")),
        };
        r.unwrap_or_else(Fault::into_response)
    }

    fn element_of(&self, window: u64) -> Result<IUIAutomationElement, Fault> {
        let h = hwnd(window).ok_or_else(no_window)?;
        // SAFETY: any handle value is accepted (a stale one fails).
        unsafe { self.auto.ElementFromHandleBuildCache(h, &self.tree_cache) }
            .map_err(|e| uia_fault("the window", &e))
    }

    // ------------------------------------------------------------------ ui.tree

    fn tree(&mut self, window: u64, depth: u32) -> Result<GuestResponse, Fault> {
        // The window's earlier references end with this request, whatever its outcome.
        self.refs.forget(window);
        let root = self.element_of(window)?;
        let mut w = Walk {
            nodes: Vec::new(),
            elems: Vec::new(),
            max_depth: depth,
            deadline: Instant::now() + TREE_BUDGET,
            truncated: false,
            stop: false,
        };
        self.push(&mut w, root.clone(), 0);
        self.children(&mut w, &root, 0);
        self.refs.put(window, w.elems);
        Ok(GuestResponse::Tree(UiTree {
            nodes: w.nodes,
            truncated: w.truncated,
        }))
    }

    fn push(&self, w: &mut Walk, el: IUIAutomationElement, depth: u32) {
        w.nodes.push(node(&el, w.nodes.len(), depth));
        w.elems.push(el);
    }

    fn children(&self, w: &mut Walk, parent: &IUIAutomationElement, depth: u32) {
        if depth >= w.max_depth {
            // Only to tell whether something was left out (once is enough).
            if !w.truncated && Instant::now() < w.deadline {
                // SAFETY: valid objects.
                if let Ok(Some(_)) = opt(unsafe { self.walker.GetFirstChildElement(parent) }) {
                    w.truncated = true;
                }
            }
            return;
        }
        // SAFETY: valid objects.
        let first = unsafe {
            self.walker
                .GetFirstChildElementBuildCache(parent, &self.tree_cache)
        };
        let mut next = match opt(first) {
            Ok(c) => c,
            Err(_) => {
                w.truncated = true;
                w.stop = true;
                return;
            }
        };
        while let Some(child) = next {
            if w.nodes.len() >= MAX_TREE_NODES || Instant::now() >= w.deadline {
                w.truncated = true;
                w.stop = true;
                return;
            }
            self.push(w, child.clone(), depth + 1);
            self.children(w, &child, depth + 1);
            if w.stop {
                return;
            }
            // SAFETY: valid objects.
            let sib = unsafe {
                self.walker
                    .GetNextSiblingElementBuildCache(&child, &self.tree_cache)
            };
            next = match opt(sib) {
                Ok(s) => s,
                Err(_) => {
                    w.truncated = true;
                    w.stop = true;
                    return;
                }
            };
        }
    }

    // ------------------------------------------------------------------ ui.act

    fn act(
        &mut self,
        window: u64,
        r: &str,
        action: UiAction,
        value: Option<&str>,
    ) -> Result<(), Fault> {
        let el = self.refs.get(window, r).map_err(|m| match m {
            RefMiss::NoTree => Fault::new(
                GuestErrorCode::NoElement,
                "no tree of this window is held; take ui.tree first",
            ),
            RefMiss::NoNode => Fault::new(
                GuestErrorCode::NoElement,
                "the window's latest tree has no such ref",
            ),
        })?;
        let fail = |e: windows::core::Error| uia_fault("the action", &e);
        let unsupported =
            |what: &str| Fault::failed(format!("the element does not support {what}"));
        // SAFETY: valid objects; the pattern calls are plain COM calls.
        unsafe {
            match action {
                UiAction::Invoke => {
                    if let Some(p) = pattern::<IUIAutomationInvokePattern>(el, UIA_InvokePatternId)
                        .map_err(fail)?
                    {
                        return p.Invoke().map_err(fail);
                    }
                    match pattern::<IUIAutomationLegacyIAccessiblePattern>(
                        el,
                        UIA_LegacyIAccessiblePatternId,
                    )
                    .map_err(fail)?
                    {
                        Some(p) => p.DoDefaultAction().map_err(fail),
                        None => Err(unsupported("invoke")),
                    }
                }
                UiAction::Focus => el.SetFocus().map_err(fail),
                UiAction::SetValue => {
                    let p = pattern::<IUIAutomationValuePattern>(el, UIA_ValuePatternId)
                        .map_err(fail)?
                        .ok_or_else(|| unsupported("setValue"))?;
                    p.SetValue(&BSTR::from(value.unwrap_or(""))).map_err(fail)
                }
                UiAction::Toggle => pattern::<IUIAutomationTogglePattern>(el, UIA_TogglePatternId)
                    .map_err(fail)?
                    .ok_or_else(|| unsupported("toggle"))?
                    .Toggle()
                    .map_err(fail),
                UiAction::Expand | UiAction::Collapse => {
                    let p = pattern::<IUIAutomationExpandCollapsePattern>(
                        el,
                        UIA_ExpandCollapsePatternId,
                    )
                    .map_err(fail)?
                    .ok_or_else(|| unsupported("expand and collapse"))?;
                    if action == UiAction::Expand {
                        p.Expand().map_err(fail)
                    } else {
                        p.Collapse().map_err(fail)
                    }
                }
                UiAction::Select => {
                    pattern::<IUIAutomationSelectionItemPattern>(el, UIA_SelectionItemPatternId)
                        .map_err(fail)?
                        .ok_or_else(|| unsupported("select"))?
                        .Select()
                        .map_err(fail)
                }
                UiAction::ScrollIntoView => {
                    pattern::<IUIAutomationScrollItemPattern>(el, UIA_ScrollItemPatternId)
                        .map_err(fail)?
                        .ok_or_else(|| unsupported("scrollIntoView"))?
                        .ScrollIntoView()
                        .map_err(fail)
                }
            }
        }
    }

    // ------------------------------------------------------------------ page.read

    fn page(&mut self, window: u64, mode: PageMode) -> Result<GuestResponse, Fault> {
        let root = self.element_of(window)?;
        let fail = |e: windows::core::Error| uia_fault("the page", &e);
        // SAFETY: valid objects; the variant is a plain integer.
        unsafe {
            let cond = self
                .auto
                .CreatePropertyCondition(
                    UIA_ControlTypePropertyId,
                    &int_variant(UIA_DocumentControlTypeId.0),
                )
                .map_err(fail)?;
            let doc = opt(root.FindFirst(TreeScope_Descendants, &cond))
                .map_err(fail)?
                .ok_or_else(|| {
                    Fault::new(
                        GuestErrorCode::NoElement,
                        "the window shows no web page (no document element)",
                    )
                })?;
            let title = doc.CurrentName().map(|b| b.to_string()).unwrap_or_default();
            let title = if title.trim().is_empty() {
                root.CachedName().map(|b| b.to_string()).unwrap_or_default()
            } else {
                title
            };
            let url = pattern_current::<IUIAutomationValuePattern>(&doc, UIA_ValuePatternId)
                .and_then(|p| p.CurrentValue().ok())
                .map(|b| b.to_string())
                .and_then(model::page_url);
            let mut page = Page {
                title: model::label(title),
                url,
                text: String::new(),
                links: Vec::new(),
                truncated: false,
            };
            match mode {
                PageMode::Text => {
                    let tp = pattern_current::<IUIAutomationTextPattern>(&doc, UIA_TextPatternId)
                        .ok_or_else(|| Fault::failed("the page does not give its text"))?;
                    let range = tp.DocumentRange().map_err(fail)?;
                    let text = range.GetText(model::PAGE_TEXT_ASK).map_err(fail)?;
                    let units = text.len();
                    let (t, cut) = model::page_text(String::from_utf16_lossy(&text), units);
                    page.text = t;
                    page.truncated = cut;
                }
                PageMode::Links => {
                    let cond = self
                        .auto
                        .CreatePropertyCondition(
                            UIA_ControlTypePropertyId,
                            &int_variant(UIA_HyperlinkControlTypeId.0),
                        )
                        .map_err(fail)?;
                    let all =
                        opt(doc.FindAllBuildCache(TreeScope_Descendants, &cond, &self.link_cache))
                            .map_err(fail)?;
                    if let Some(all) = all {
                        let n = all.Length().map_err(fail)?;
                        for i in 0..n {
                            if page.links.len() >= MAX_PAGE_LINKS {
                                page.truncated = true;
                                break;
                            }
                            let Ok(el) = all.GetElement(i) else { continue };
                            let name = el.CachedName().map(|b| b.to_string()).unwrap_or_default();
                            let url = pattern::<IUIAutomationValuePattern>(&el, UIA_ValuePatternId)
                                .ok()
                                .flatten()
                                .and_then(|p| p.CachedValue().ok())
                                .map(|b| b.to_string())
                                .unwrap_or_default();
                            match model::link(name, url) {
                                Some(l) => page.links.push(l),
                                None => page.truncated = true,
                            }
                        }
                    }
                }
            }
            Ok(GuestResponse::Page(page))
        }
    }

    // ------------------------------------------------------------------ cred.fill

    /// What UI Automation sees now of the foreground window `fg` and the focused element (see
    /// [`Probe`]): the element's kind, the addresses of every page (document) it is in up to its
    /// top-level window, and whether that window is `fg`. A walk that does not reach the top
    /// within [`MAX_ANCESTORS`] leaves `focus_in_foreground` false (refused).
    fn probe(
        &self,
        fg: HWND,
        exe: String,
        focused: &IUIAutomationElement,
    ) -> Result<Probe, Fault> {
        let fail = |e: windows::core::Error| uia_fault("the focused element", &e);
        let mut p = Probe {
            foreground_exe: exe,
            ..Probe::default()
        };
        // SAFETY: valid objects; plain property reads.
        unsafe {
            p.control_type = focused.CurrentControlType().map_err(fail)?.0;
            p.is_password = focused.CurrentIsPassword().is_ok_and(|b| b.as_bool());
            p.enabled = focused.CurrentIsEnabled().is_ok_and(|b| b.as_bool());
            p.read_only =
                pattern_current::<IUIAutomationValuePattern>(focused, UIA_ValuePatternId)
                    .and_then(|v| v.CurrentIsReadOnly().ok())
                    .is_some_and(|b| b.as_bool());
            let root = self.auto.GetRootElement().map_err(fail)?;
            let mut cur = focused.clone();
            let mut top = None;
            for _ in 0..MAX_ANCESTORS {
                // Every document up to the window, nearest first: `cred::decide` checks the
                // nearest and the outermost (the tab's root, which the page cannot make). A
                // document without a value is kept as "" (fail closed at the ends). One past
                // the limit is enough for `decide` to refuse.
                if p.documents.len() <= cred::MAX_DOCUMENTS
                    && cur.CurrentControlType().is_ok_and(|c| c == UIA_DocumentControlTypeId)
                {
                    p.documents.push(
                        pattern_current::<IUIAutomationValuePattern>(&cur, UIA_ValuePatternId)
                            .and_then(|v| v.CurrentValue().ok())
                            .map(|b| b.to_string())
                            .unwrap_or_default(),
                    );
                }
                let Some(parent) = opt(self.walker.GetParentElement(&cur)).map_err(fail)? else {
                    break;
                };
                if self
                    .auto
                    .CompareElements(&parent, &root)
                    .is_ok_and(|b| b.as_bool())
                {
                    top = Some(cur);
                    break;
                }
                cur = parent;
            }
            p.focus_in_foreground =
                top.is_some_and(|t| t.CurrentNativeWindowHandle().is_ok_and(|h| h == fg));
        }
        Ok(p)
    }

    /// `cred.fill` (design `agent-desktop-vm.md` D4): the checks of [`cred::decide`] on what UI
    /// Automation sees now, then, once more right before typing, the same focus in the same
    /// foreground window and enough time left for the answer; then the value is typed. The
    /// refusals and errors never hold the value (nor its length).
    fn fill(
        &mut self,
        field: CredKind,
        sites: &[String],
        value: &Secret,
    ) -> Result<GuestResponse, Fault> {
        let refused = |reason| Ok(GuestResponse::FillRefused { reason });
        let Some((fg, exe)) = toplevel::foreground_with_exe() else {
            return refused(FillRefusal::NotBrowser);
        };
        if !cred::is_browser(&exe) {
            return refused(FillRefusal::NotBrowser);
        }
        // SAFETY: a valid object.
        let focused = match opt(unsafe { self.auto.GetFocusedElement() }) {
            Ok(Some(f)) => f,
            Ok(None) => return refused(FillRefusal::NoFocus),
            Err(e) => return Err(uia_fault("the focused element", &e)),
        };
        let probe = self.probe(fg, exe, &focused)?;
        let origin = match cred::decide(&probe, field, sites) {
            Ok(o) => o,
            Err(r) => return refused(r),
        };
        // SAFETY: valid objects; plain calls.
        let same = unsafe {
            opt(self.auto.GetFocusedElement()).ok().flatten().is_some_and(|now| {
                self.auto
                    .CompareElements(&now, &focused)
                    .is_ok_and(|b| b.as_bool())
            }) && GetForegroundWindow() == fg
        };
        // The time last: the calls above can take longer than the margin themselves.
        if !same || offload::job_deadline().is_some_and(|d| Instant::now() + FILL_MARGIN > d) {
            return refused(FillRefusal::FocusMoved);
        }
        super::type_secret(value.expose()).map_err(|f| {
            Fault::new(
                f.code,
                "typing the saved login was interrupted; part of it may be in the field: clear \
                 the field before you try again",
            )
        })?;
        Ok(GuestResponse::Filled { origin })
    }
}

/// `cred.fill`: nothing is typed later than this before the serving thread stops waiting.
const FILL_MARGIN: Duration = Duration::from_millis(1500);
/// Ancestors walked at most from the focused element up to its top-level window.
const MAX_ANCESTORS: usize = 64;

fn no_window() -> Fault {
    Fault::new(GuestErrorCode::NoWindow, "no such window")
}

/// The cached pattern `T` of `el`, `None` if the element does not have it.
///
/// # Safety
/// `el` is a valid element whose cache request asked for the pattern (else `None`).
unsafe fn pattern<T: Interface>(
    el: &IUIAutomationElement,
    id: UIA_PATTERN_ID,
) -> windows::core::Result<Option<T>> {
    // Cached first (no call to the provider); the current one for elements cached without it.
    // SAFETY: as documented.
    match opt(unsafe { el.GetCachedPatternAs::<T>(id) }) {
        Ok(Some(p)) => Ok(Some(p)),
        // SAFETY: as documented.
        _ => opt(unsafe { el.GetCurrentPatternAs::<T>(id) }),
    }
}

/// The current pattern `T` of `el`, `None` if it has none (or the call failed).
///
/// # Safety
/// `el` is a valid element.
unsafe fn pattern_current<T: Interface>(
    el: &IUIAutomationElement,
    id: UIA_PATTERN_ID,
) -> Option<T> {
    // SAFETY: as documented.
    opt(unsafe { el.GetCurrentPatternAs::<T>(id) })
        .ok()
        .flatten()
}

/// A tree node from an element's cached properties (no call to the provider).
fn node(el: &IUIAutomationElement, index: usize, depth: u32) -> UiNode {
    // SAFETY: cached reads of a valid element; a property that is not there is an error, read
    // as its default.
    unsafe {
        let ct = el.CachedControlType().unwrap_or(UIA_CONTROLTYPE_ID(0)).0;
        let name = el.CachedName().map(|b| b.to_string()).unwrap_or_default();
        let rect = el
            .CachedBoundingRectangle()
            .ok()
            .and_then(|r| model::rect(r.left, r.top, r.right, r.bottom));
        let mut f = Flags {
            enabled: el.CachedIsEnabled().map_or(true, |b| b.as_bool()),
            focused: el.CachedHasKeyboardFocus().is_ok_and(|b| b.as_bool()),
            offscreen: el.CachedIsOffscreen().is_ok_and(|b| b.as_bool()),
            password: el.CachedIsPassword().is_ok_and(|b| b.as_bool()),
            ..Flags::default()
        };
        let mut value = None;
        if let Ok(p) = el.GetCachedPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId) {
            f.read_only = p.CachedIsReadOnly().ok().map(|b| b.as_bool());
            if !f.password {
                value = p.CachedValue().ok().map(|b| model::label(b.to_string()));
            }
        }
        if let Ok(p) = el.GetCachedPatternAs::<IUIAutomationTogglePattern>(UIA_TogglePatternId) {
            f.toggle = p.CachedToggleState().ok().map(|s| s.0);
        }
        if let Ok(p) =
            el.GetCachedPatternAs::<IUIAutomationExpandCollapsePattern>(UIA_ExpandCollapsePatternId)
        {
            f.expand = p.CachedExpandCollapseState().ok().map(|s| s.0);
        }
        if let Ok(p) =
            el.GetCachedPatternAs::<IUIAutomationSelectionItemPattern>(UIA_SelectionItemPatternId)
        {
            f.selected = p.CachedIsSelected().ok().map(|b| b.as_bool());
        }
        UiNode {
            node: model::node_ref(index),
            depth,
            role: model::role(ct).to_owned(),
            name: model::label(name),
            value,
            states: model::states(&f),
            rect,
        }
    }
}
