//! 에이전트끼리 대화 (agent-to-agent talk, design `ai-talk-group.md` §6.2, SEC-TALK-17): the
//! pure parts. The glue is `live::ai_rooms::group` (MCP `say_to` through `orch_wire`).
//!
//! * [`Exchange`]: one chat room's agent talk for the owner's **current** message (the latest
//!   one that is not a secret or a CLI command): the count of `say_to` calls (at most
//!   [`MAX_EXCHANGES`]; a relay-back never counts), the one open ask per asking agent
//!   ([`Pending`]), whether the owner stopped it. A new owner message replaces it (the count
//!   starts again); the emergency lock, a history lock or clear and the room's deletion drop it.
//!   The count lives on the Bridge only: neither the phone nor an agent ever says it.
//! * [`Exchange::check`] and [`target_check`]: why a `say_to` is refused ([`SayRefusal`]).
//! * [`hint`]: the line a lane with MCP gets in its framed text (the room's other agents, the
//!   tool, the count left).

use std::collections::HashMap;

/// `say_to` calls per owner message at most (owner decision 2026-12-14).
pub(crate) const MAX_EXCHANGES: u8 = 100;
/// `send_image` posts per owner message at most, all agents of the room together (design §6.3).
pub(crate) const MAX_IMAGES_PER_MESSAGE: u8 = 10;
/// The line a lane with MCP gets while images may still be posted for the message.
pub(crate) const IMAGE_HINT: &str =
    "이미지를 보여 주려면 방 폴더에 저장한 뒤 agettalk 도구 send_image(path, caption)로 올리세요.";
/// The deepest step an exchange makes (each ask and each relay-back is one deeper than the turn
/// it came from): never more than every ask and its answer in a row.
pub(crate) const MAX_DEPTH: u8 = 2 * MAX_EXCHANGES + 1;

/// Why a `say_to` is refused: its MCP `structuredContent.error`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SayRefusal {
    /// The caller's lane is not in its own turn of the room's current conversation (no owner
    /// message, a newer one, a secret or CLI command, its turn was of an older message or has
    /// ended).
    NoConversation,
    /// The owner stopped the agents' talk for this message (`talk.stop_exchange`).
    Stopped,
    /// [`MAX_EXCHANGES`] were used for this message.
    Limit,
    /// The caller's earlier ask is still open (its answer has not reached it yet).
    Busy,
    UnknownAgent,
    SelfTarget,
    /// The target has no running lane in the room, is turned off or limited by the owner.
    Unavailable,
}

impl SayRefusal {
    pub(crate) fn code(self) -> &'static str {
        match self {
            SayRefusal::NoConversation => "talk.no_conversation",
            SayRefusal::Stopped => "talk.stopped",
            SayRefusal::Limit => "talk.limit",
            SayRefusal::Busy => "talk.busy",
            SayRefusal::UnknownAgent => "talk.unknown_agent",
            SayRefusal::SelfTarget => "talk.self",
            SayRefusal::Unavailable => "talk.unavailable",
        }
    }
}

/// One open ask: from the `say_to` until its answer is written to the asker (or nothing can come
/// of it any more: the target's step failed or ended, a lane ended, the owner stopped it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) target: String,
    pub(crate) asker_lane: String,
    pub(crate) target_lane: String,
    /// The asker's folder: where the answer back is queued (the ask itself is queued in the
    /// target lane's own folder).
    pub(crate) cwd: String,
    /// The ask's entry in the room's transcript: the answer is the target's replies after it.
    pub(crate) ask_n: u64,
}

/// See the module docs.
#[derive(Debug, Clone)]
pub(crate) struct Exchange {
    /// The owner's message this talk belongs to.
    pub(crate) gmid: String,
    /// The owner's device that sent it (every step is checked against its rights at its write,
    /// as the owner's own steps are).
    pub(crate) device: String,
    /// The owner's text (routing tokens removed): the context of every step an agent causes.
    pub(crate) owner_text: String,
    /// `say_to` calls taken.
    pub(crate) used: u8,
    /// Steps known so far (the owner's targets, then one per ask and per relay-back):
    /// `relay.step.of` of the next inserted step.
    pub(crate) of: usize,
    pub(crate) stopped: bool,
    /// The cap notice (`talk.exchange{capped}`) went out.
    pub(crate) capped: bool,
    /// `talk.exchange{running}` went out and `ended` (or `stopped`) not yet.
    pub(crate) running: bool,
    /// `send_image` posts taken (or under way) for this message (design §6.3): at most
    /// [`MAX_IMAGES_PER_MESSAGE`], all agents together.
    pub(crate) images: u8,
    /// Asking agent → its open ask.
    pub(crate) pending: HashMap<String, Pending>,
}

impl Exchange {
    pub(crate) fn new(gmid: &str, device: &str, owner_text: &str, steps: usize) -> Self {
        Self {
            gmid: gmid.to_owned(),
            device: device.to_owned(),
            owner_text: owner_text.to_owned(),
            used: 0,
            of: steps,
            stopped: false,
            capped: false,
            running: false,
            images: 0,
            pending: HashMap::new(),
        }
    }

    /// Asks left for this owner message.
    pub(crate) fn remaining(&self) -> u8 {
        MAX_EXCHANGES.saturating_sub(self.used)
    }

    /// Takes one image post of `caller_turn` (the owner message of the caller's own turn, or, once
    /// that ended, the one last written to its lane; unlike [`Exchange::check`]'s):
    /// `Err` is the wire code. Give it back with [`Exchange::image_failed`] if it fails.
    pub(crate) fn take_image(&mut self, caller_turn: Option<&str>) -> Result<(), &'static str> {
        if caller_turn != Some(self.gmid.as_str()) {
            return Err("image.no_conversation");
        }
        if self.stopped {
            return Err("image.stopped");
        }
        if self.images >= MAX_IMAGES_PER_MESSAGE {
            return Err("image.limit");
        }
        self.images += 1;
        Ok(())
    }

    /// Whether an image may still be posted for this message (the image hint is shown only
    /// then): not stopped by the owner, not all taken.
    pub(crate) fn images_open(&self) -> bool {
        !self.stopped && self.images < MAX_IMAGES_PER_MESSAGE
    }

    /// An image taken with [`Exchange::take_image`] was not posted.
    pub(crate) fn image_failed(&mut self) {
        self.images = self.images.saturating_sub(1);
    }

    /// Whether `caller` may ask now. `caller_turn`: the owner message of the turn its lane is in
    /// now (`None`: not in a turn).
    pub(crate) fn check(&self, caller: &str, caller_turn: Option<&str>) -> Result<(), SayRefusal> {
        if caller_turn != Some(self.gmid.as_str()) {
            return Err(SayRefusal::NoConversation);
        }
        if self.stopped {
            return Err(SayRefusal::Stopped);
        }
        if self.used >= MAX_EXCHANGES {
            return Err(SayRefusal::Limit);
        }
        if self.pending.contains_key(caller) {
            return Err(SayRefusal::Busy);
        }
        Ok(())
    }

    /// Whether anything of the talk is still open (an ask without its answer written).
    pub(crate) fn idle(&self) -> bool {
        self.pending.is_empty()
    }
}

/// The target of a `say_to`: `target` is the agent its handle names in the room (`None`:
/// unknown), `available` whether it has a running lane there and may be asked.
pub(crate) fn target_check(
    caller: &str,
    target: Option<&str>,
    available: bool,
) -> Result<(), SayRefusal> {
    match target {
        None => Err(SayRefusal::UnknownAgent),
        Some(t) if t == caller => Err(SayRefusal::SelfTarget),
        Some(_) if !available => Err(SayRefusal::Unavailable),
        Some(_) => Ok(()),
    }
}

/// The hint line of a lane that may call `say_to` (design §6.2): `others` are the room's other
/// agents that may be asked now (display name, handle), `remaining` the asks left. `None` when
/// there is nobody to ask or nothing left. Names are the PC registry's; the builder cleans them
/// like everything else it frames.
pub(crate) fn hint(others: &[(String, String)], remaining: u8) -> Option<String> {
    if others.is_empty() || remaining == 0 {
        return None;
    }
    let list: Vec<String> = others
        .iter()
        .map(|(name, handle)| format!("{name}(@{handle})"))
        .collect();
    Some(format!(
        "이 방의 다른 에이전트: {}\n궁금한 점이 있으면 agettalk 도구 say_to(@이름, 내용)로 \
         물어볼 수 있습니다 (남은 횟수 {remaining}/{MAX_EXCHANGES})",
        list.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pending(target: &str) -> Pending {
        Pending {
            target: target.into(),
            asker_lane: "l1".into(),
            target_lane: "l2".into(),
            cwd: "/r/f".into(),
            ask_n: 1,
        }
    }

    #[test]
    fn the_hint_names_the_others_and_the_count() {
        let others = vec![
            ("Codex".to_owned(), "codex".to_owned()),
            ("Gemini".to_owned(), "gemini".to_owned()),
        ];
        assert_eq!(
            hint(&others, 7).unwrap(),
            "이 방의 다른 에이전트: Codex(@codex), Gemini(@gemini)\n궁금한 점이 있으면 \
             agettalk 도구 say_to(@이름, 내용)로 물어볼 수 있습니다 (남은 횟수 7/100)"
        );
        // Nothing left, or nobody to ask: no hint.
        assert_eq!(hint(&others, 0), None);
        assert_eq!(hint(&[], MAX_EXCHANGES), None);
    }

    #[test]
    fn images_are_counted_per_message_in_the_callers_turn() {
        let mut x = Exchange::new("g1", "dev", "hi", 1);
        assert_eq!(x.take_image(None), Err("image.no_conversation"));
        assert_eq!(x.take_image(Some("g0")), Err("image.no_conversation"));
        for _ in 0..MAX_IMAGES_PER_MESSAGE {
            assert_eq!(x.take_image(Some("g1")), Ok(()));
        }
        assert_eq!(x.take_image(Some("g1")), Err("image.limit"));
        // One that failed is given back.
        x.image_failed();
        assert_eq!(x.take_image(Some("g1")), Ok(()));
        // The say_to count is its own.
        assert_eq!(x.remaining(), MAX_EXCHANGES);
        assert!(!x.images_open());
    }

    /// Once the owner stopped the talk no image is taken, and the hint is gone.
    #[test]
    fn a_stopped_exchange_takes_no_image() {
        let mut x = Exchange::new("g1", "dev", "hi", 1);
        assert!(x.images_open());
        x.stopped = true;
        assert!(!x.images_open());
        assert_eq!(x.take_image(Some("g1")), Err("image.stopped"));
        assert_eq!(x.take_image(Some("g0")), Err("image.no_conversation"));
        assert_eq!(x.images, 0);
    }

    #[test]
    fn say_to_checks_in_order() {
        let mut x = Exchange::new("g1", "dev", "hi", 2);
        assert_eq!(x.remaining(), MAX_EXCHANGES);
        // Not in the conversation: its lane's turn is of another message, or none.
        assert_eq!(x.check("a", Some("g0")), Err(SayRefusal::NoConversation));
        assert_eq!(x.check("a", None), Err(SayRefusal::NoConversation));
        assert_eq!(x.check("a", Some("g1")), Ok(()));
        // One open ask per caller.
        x.pending.insert("a".into(), pending("b"));
        assert_eq!(x.check("a", Some("g1")), Err(SayRefusal::Busy));
        assert_eq!(x.check("b", Some("g1")), Ok(()));
        assert!(!x.idle());
        // The cap.
        x.used = MAX_EXCHANGES;
        assert_eq!(x.check("b", Some("g1")), Err(SayRefusal::Limit));
        assert_eq!(x.remaining(), 0);
        // Stopped by the owner.
        x.used = 0;
        x.stopped = true;
        assert_eq!(x.check("b", Some("g1")), Err(SayRefusal::Stopped));
        // The target.
        assert_eq!(target_check("a", None, true), Err(SayRefusal::UnknownAgent));
        assert_eq!(
            target_check("a", Some("a"), true),
            Err(SayRefusal::SelfTarget)
        );
        assert_eq!(
            target_check("a", Some("b"), false),
            Err(SayRefusal::Unavailable)
        );
        assert_eq!(target_check("a", Some("b"), true), Ok(()));
        for r in [
            SayRefusal::NoConversation,
            SayRefusal::Stopped,
            SayRefusal::Limit,
            SayRefusal::Busy,
            SayRefusal::UnknownAgent,
            SayRefusal::SelfTarget,
            SayRefusal::Unavailable,
        ] {
            assert!(r.code().starts_with("talk."));
        }
    }
}
