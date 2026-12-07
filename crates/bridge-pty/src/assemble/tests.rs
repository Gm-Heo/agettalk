use super::*;

fn none(_: &str) -> bool {
    false
}

struct T {
    conv: TerminalConverter,
    a: Assembler,
    t0: Instant,
}

impl T {
    fn new(rows: u16, cols: u16) -> Self {
        Self {
            conv: TerminalConverter::new(rows, cols),
            a: Assembler::new("out-g1"),
            t0: Instant::now(),
        }
    }

    fn at(&self, ms: u64) -> Instant {
        self.t0 + Duration::from_millis(ms)
    }

    fn feed(&mut self, ms: u64, bytes: &[u8]) -> Vec<Piece> {
        self.feed_masked(ms, bytes, &none)
    }

    fn feed_masked(&mut self, ms: u64, bytes: &[u8], mask: Mask<'_>) -> Vec<Piece> {
        self.conv.feed(bytes);
        let now = self.at(ms);
        self.a.on_output(&mut self.conv, now, mask)
    }

    fn tick(&mut self, ms: u64) -> Vec<Piece> {
        let now = self.at(ms);
        self.a.tick(now, &none)
    }
}

fn outputs(p: &[Piece]) -> Vec<&Block> {
    p.iter()
        .filter_map(|p| match p {
            Piece::Output(b) => Some(b),
            Piece::Delta(_) => None,
        })
        .collect()
}

fn deltas(p: &[Piece]) -> Vec<&Delta> {
    p.iter()
        .filter_map(|p| match p {
            Piece::Delta(d) => Some(d),
            Piece::Output(_) => None,
        })
        .collect()
}

/// A prompt coming back closes the block at once: the lines above it, joined by `\n`.
#[test]
fn a_prompt_closes_the_block() {
    let mut t = T::new(10, 40);
    let p = t.feed(0, b"hello\r\nworld\r\n> ");
    let out = outputs(&p);
    assert_eq!(out.len(), 1, "{p:?}");
    assert_eq!(out[0].text, "hello\nworld");
    assert_eq!(out[0].message_id, "out-g1-1");
    assert!(!out[0].truncated && !out[0].masked && !out[0].screen);
    // Nothing more until new output.
    assert!(t.tick(5_000).is_empty());
}

/// Rows above the cursor are taken once settled (700 ms) and announced as deltas; 1.5 s of
/// quiet closes the block.
#[test]
fn settled_rows_become_deltas_and_quiet_closes() {
    let mut t = T::new(10, 40);
    assert!(t.feed(0, b"line1\r\n").is_empty());
    assert!(t.tick(699).is_empty());
    assert_eq!(t.a.next_deadline(), Some(t.at(700)));
    let p = t.tick(700);
    let d = deltas(&p);
    assert_eq!(d.len(), 1);
    assert_eq!((d[0].text.as_str(), d[0].replace_from), ("line1", 0));
    assert!(t.feed(800, b"line2\r\n").is_empty());
    let p = t.tick(1_500);
    let d = deltas(&p);
    assert_eq!((d[0].text.as_str(), d[0].replace_from), ("\nline2", 5));
    assert!(outputs(&t.tick(2_299)).is_empty());
    let p = t.tick(2_300);
    let out = outputs(&p);
    assert_eq!(out[0].text, "line1\nline2");
    assert_eq!(out[0].message_id, d[0].message_id);
    // The next block has the next id.
    let p = t.feed(3_000, b"again\r\n> ");
    assert_eq!(outputs(&p)[0].message_id, "out-g1-2");
}

/// A delta that was not delivered is sent again from where it started.
#[test]
fn a_lost_delta_is_resent() {
    let mut t = T::new(10, 40);
    t.feed(0, b"one\r\n");
    let p = t.tick(700);
    let d = deltas(&p)[0].clone();
    t.a.delta_lost(&d.message_id, d.replace_from);
    // At the next chance (here: more output) it goes again from where it started.
    let p = t.feed(800, b"two\r\n");
    let d2 = deltas(&p);
    assert_eq!((d2[0].text.as_str(), d2[0].replace_from), ("one", 0));
    let p = t.tick(1_500);
    let d3 = deltas(&p);
    assert_eq!((d3[0].text.as_str(), d3[0].replace_from), ("\ntwo", 3));
    // An unknown message id changes nothing.
    t.a.delta_lost("out-other-1", 0);
    assert!(deltas(&t.tick(1_600)).is_empty());
}

/// The user's text that the CLI shows back is not output again; a look-alike is kept.
#[test]
fn the_input_echo_is_left_out() {
    let mut t = T::new(10, 60);
    t.feed(0, b"> ");
    assert!(t.a.user_input(t.at(10), Some("hello"), &none).is_empty());
    let p = t.feed(20, b"hello\r\nanswer: hello\r\n> ");
    // `hello` is on the prompt's row (`> hello`): the echo. `answer: hello` is the CLI's.
    assert_eq!(outputs(&p)[0].text, "answer: hello");
    // A short input such as `y` does not remove a word that ends with it.
    t.a.user_input(t.at(30), Some("y"), &none);
    let p = t.feed(40, b"y\r\nReady\r\n> ");
    assert_eq!(outputs(&p)[0].text, "Ready");
    t.a.user_input(t.at(50), Some("y"), &none);
    let p = t.feed(60, b"\r\nReady\r\n> ");
    assert_eq!(outputs(&p)[0].text, "Ready");
    // Two lines of input, both echoed after a prompt.
    t.a.user_input(t.at(70), Some("first\nsecond"), &none);
    let p = t.feed(80, b"... first\r\n... second\r\nok\r\n> ");
    assert_eq!(outputs(&p)[0].text, "ok");
}

/// Spinner frames, progress bars and bare prompt rows are not part of a block; bullets are.
#[test]
fn spinners_and_progress_bars_are_left_out() {
    let mut t = T::new(12, 60);
    let p = t.feed(
        0,
        "⠋ Working on it\r\n✻ Thinking…\r\nreal line\r\n[██████████░░░░░░] 62%\r\n#########################  9/10\r\n- a bullet\r\n* another\r\n>\r\n> "
            .as_bytes(),
    );
    assert_eq!(outputs(&p)[0].text, "real line\n- a bullet\n* another");
    assert!(is_noise("⣾"));
    assert!(!is_noise("- item"));
    assert!(!is_noise("=========="), "a rule without a number");
    assert!(!is_noise("100% done"));
}

/// Blocks stay within 32 KiB; what does not fit goes on in the next block, nothing is lost.
#[test]
fn blocks_are_bounded_and_split() {
    let mut t = T::new(24, 200);
    let lines: Vec<String> = (0..500)
        .map(|i| format!("{i:04}{}", "x".repeat(96)))
        .collect();
    let mut bytes = Vec::new();
    for l in &lines {
        bytes.extend_from_slice(l.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"> ");
    let p = t.feed(0, &bytes);
    let out = outputs(&p);
    assert!(out.len() >= 2, "{}", out.len());
    assert!(out.iter().all(|b| b.text.len() <= MAX_BLOCK_BYTES));
    assert!(out.iter().all(|b| !b.truncated));
    let all = out
        .iter()
        .map(|b| b.text.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(all, lines.join("\n"));
}

/// More rows than the scrollback holds, in one chunk: the block says it is truncated.
#[test]
fn lost_rows_make_the_block_truncated() {
    let mut t = T::new(5, 20);
    let mut bytes = Vec::new();
    for i in 0..1_200 {
        bytes.extend_from_slice(format!("{i}\r\n").as_bytes());
    }
    bytes.extend_from_slice(b"> ");
    let p = t.feed(0, &bytes);
    let out = outputs(&p);
    assert!(!out.is_empty());
    assert!(out[0].truncated);
    assert!(out.last().unwrap().text.ends_with("1199"));
}

/// Only safe text: no escape sequences, link targets, clipboard data or titles.
#[test]
fn control_sequences_never_reach_a_block() {
    let mut t = T::new(10, 80);
    let p = t.feed(
        0,
        b"\x1b]8;;https://evil.example/x\x1b\\link\x1b]8;;\x1b\\ \x1b]52;c;QUJD\x07\x1b[31mred\x1b[0m\x1b]0;title\x07 \xe2\x80\xaeabc\x07\r\n> ",
    );
    let text = &outputs(&p)[0].text;
    assert_eq!(text, "link red abc");
    assert!(text.chars().all(|c| !c.is_control()));
}

/// Korean, emoji and wide characters: rows that wrap are one line; delta offsets count
/// characters.
#[test]
fn wide_characters_and_wrapped_rows() {
    let mut t = T::new(6, 10);
    t.feed(0, "가나다라마바사아자차카\r\n".as_bytes());
    let p = t.tick(700);
    let d = deltas(&p);
    assert_eq!(d[0].text, "가나다라마바사아자차카");
    let p = t.feed(800, "😀 이모지\r\n> ".as_bytes());
    let out = outputs(&p);
    assert_eq!(out[0].text, "가나다라마바사아자차카\n😀 이모지");
    // A wrapped line split across a block boundary still keeps every character whole.
    assert!(out[0].text.is_char_boundary(out[0].text.len()));
    t.feed(900, b"abc\r\n");
    let p = t.tick(1_600);
    assert_eq!(deltas(&p)[0].replace_from, 0, "a new block");
}

/// Masked rows are empty lines in a block marked `masked`.
#[test]
fn masked_rows_are_empty() {
    let mut t = T::new(10, 40);
    let mask = |s: &str| s.contains("hunter2");
    let p = t.feed_masked(0, b"pw: hunter2\r\nok\r\n> ", &mask);
    let out = outputs(&p);
    assert!(out[0].masked);
    assert!(!out[0].text.contains("hunter2"));
    assert_eq!(out[0].text.trim(), "ok");
    // Masked rows scrolled off the top too.
    let mut t = T::new(2, 40);
    let p = t.feed_masked(0, b"hunter2\r\na\r\nb\r\nc\r\n> ", &mask);
    let all: String = p
        .iter()
        .map(|p| match p {
            Piece::Delta(d) => d.text.clone(),
            Piece::Output(b) => b.text.clone(),
        })
        .collect();
    assert!(!all.contains("hunter2"));
    assert!(outputs(&p).iter().any(|b| b.masked));
}

/// A full-screen program makes no messages; leaving it makes one folded block of its last
/// screen, and line mode goes on below without repeating it.
#[test]
fn the_alternate_screen_is_one_screen_block() {
    let mut t = T::new(6, 40);
    let p = t.feed(0, b"before\r\n> ");
    assert_eq!(outputs(&p)[0].text, "before");
    let p = t.feed(10, b"\x1b[?1049h\x1b[HTUI frame\r\nmenu");
    assert!(outputs(&p).is_empty());
    assert_eq!(t.a.mode(), Mode::Screen);
    assert!(
        outputs(&t.tick(5_000)).is_empty(),
        "still on the alternate screen"
    );
    let p = t.feed(5_100, b"\x1b[?1049l");
    let out = outputs(&p);
    assert_eq!(out.len(), 1);
    assert!(out[0].screen);
    assert_eq!(out[0].text, "TUI frame\nmenu");
    assert_eq!(t.a.mode(), Mode::Line);
    let p = t.feed(5_200, b"\r\nafter\r\n> ");
    assert_eq!(outputs(&p)[0].text, "after");
}

/// A row other than the cursor's redrawn many times a second is a full-screen program too;
/// it ends after 3 s without such redraws.
#[test]
fn redraws_make_screen_mode_with_hysteresis() {
    let mut t = T::new(6, 40);
    t.feed(0, b"status 0\r\n\r\n");
    for i in 1..=5u64 {
        t.feed(
            i * 100,
            format!("\x1b[1;1H\x1b[2Kstatus {i}\x1b[3;1H").as_bytes(),
        );
    }
    assert_eq!(t.a.mode(), Mode::Screen);
    // A spinner on the cursor row alone would not have done it.
    assert!(outputs(&t.tick(3_400)).is_empty());
    assert_eq!(t.a.next_deadline(), Some(t.at(3_500)));
    let p = t.tick(3_500);
    let out = outputs(&p);
    assert!(out[0].screen && out[0].text.contains("status 5"));
    assert_eq!(t.a.mode(), Mode::Line);

    let mut t = T::new(6, 40);
    for i in 0..10u64 {
        t.feed(i * 50, format!("\r\x1b[2K⠋ {i}").as_bytes());
    }
    assert_eq!(t.a.mode(), Mode::Line, "the cursor row only");
}

/// A resize closes what is above the cursor and nothing on the screen comes again.
#[test]
fn a_resize_does_not_repeat_output() {
    let mut t = T::new(6, 40);
    t.feed(0, b"a\r\nb\r\n");
    let now = t.at(100);
    let p = t.a.before_resize(now, &none);
    assert_eq!(outputs(&p)[0].text, "a\nb");
    t.conv.resize(2, 20);
    t.a.after_resize(&t.conv, now);
    let p = t.feed(200, b"c\r\n> ");
    assert_eq!(outputs(&p)[0].text, "c");
}

/// The end of the process takes everything on the screen, the cursor row included.
#[test]
fn the_end_takes_the_last_row() {
    let mut t = T::new(6, 40);
    t.feed(0, b"working\r\nbye");
    let p = t.a.finish(t.at(10), &none);
    assert_eq!(outputs(&p)[0].text, "working\nbye");
    // A screen-mode end is the screen block.
    let mut t = T::new(6, 40);
    t.feed(0, b"\x1b[?1049hfull screen");
    let p = t.a.finish(t.at(10), &none);
    assert!(outputs(&p)[0].screen);
}
