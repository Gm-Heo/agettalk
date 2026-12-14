# UI style: Futuristic Minimalism (owner-specified, 2026-12-03)

Used for both the mobile app and the PC management program. The principle is "simple and plain." Whitespace, typography, and clarity of status rather than decoration.

## Colors

| Role | Dark (default) | Light |
|---|---|---|
| Background | `#0A0C10` | `#F6F7F9` |
| Surface (cards, input fields) | `#12151C` | `#FFFFFF` |
| Border (1px) | `#232833` | `#E3E6EC` |
| Body text | `#E8EBF2` | `#12151C` |
| Secondary text | `#8A93A6` | `#5C6577` |
| Accent (only one) | `#6EA8FF` | `#2F6BE0` |
| Warning | `#FFB86B` | `#9A4800` |
| Danger | `#FF6B7A` | `#C02B3C` |

- One accent color only. No gradients, glows, or glass effects (my message bubble and primary buttons are also solid colors).
- Do not use green that looks safe (see section 7 of `docs/design/admin-gui.md`). Convey status with shape and text too.

## Shape

- 1px border with no shadow. Corners: cards 16, message bubbles 18, input fields and buttons 12.
- Spacing in multiples of 4; left and right screen margins 16–20.
- Only terminal, code, fingerprints, and code numbers use monospace font.
- Motion is only a 150–200ms fade or move. Follow the system's reduce-motion setting (「동작 줄이기」).

## Mobile (chat-app style)

- Room list: rounded-square avatar, name and last status on one line, time and remaining time on the right, whitespace instead of dividers.
- Conversation screen: thin top bar (name + status dot and text); my input is a solid accent-colored bubble on the right; results are cards on the left; system notices are small centered text; at the bottom a rounded input field and a send button.
- Approval requests use a bottom sheet, with the target and command largest.

## PC management program

- Narrow menu on the left, card-style content on the right. The emergency block button in the top bar is always visible and has no disabled state.

## What does not change

- Security wording, confirmation steps, approval button delay, screen protection, safe rendering of remote text.
- Widget keys used by tests.

## Mobile visual direction update: "Mono Dusk" (owner-specified, 2026-12-07, based on reference image)

Match the mobile UI and UX to the feel of the reference screen the owner gave (nearly black background, people and hills drawn with white dots, large monospace title, small uppercase labels).
"Not too pixel-like": not dot art, but a **fine dot (stipple) texture**. Where a rule above conflicts with a rule below, this section takes precedence.

- **Mainly black-and-white colors**: background `#0B0B0C`, surface `#121213`, 1px border `#242426`, body text `#EDEDED`, secondary `#8C8C90`, fainter text `#5A5A5E`.
  The accent is **white** (primary buttons are white background with black text; my message bubble is also solid white). Do not use a blue accent color. Only warning `#FFB86B` and danger `#FF6B7A` use color (the ban on green is kept).
- **Fonts**: titles, numbers, status, and labels are monospace (JetBrains Mono, OFL license; if it cannot be bundled, the platform monospace); body sentences are sans-serif. For large titles, within a sentence only the **key word is bright and the rest is faint** (e.g. faint "Work from" + bright "anywhere").
- **Labels**: small uppercase with wide letter spacing (e.g. feel of `ROOMS`, `HELP CENTER`) for section names. Dividers are 1px thin lines; card borders are barely visible.
- **Particle texture**: On home, empty, and connection screens, a faint background of dotted particle hills/waves (static, CustomPainter, fixed seed). Do not put it on conversation, approval, or input screens (readability and security indications come first). Motion is only a slow 150–200ms fade, following the system "reduce motion" (「동작 줄이기」) setting.
- **UX**: One task per screen: large title + one-line description + one primary button. Status is conveyed with dots, text, and shape. The bottom input field is a rounded square; the room list shows only name, one line of last status, and time.
- **What does not change**: as in "What does not change" above (security wording, confirmation steps, approval button delay, screen protection, safe rendering of remote text, widget keys). Contrast meets WCAG AA or higher.

### Apply the same direction to the PC management program (owner-specified, 2026-12-07)

- Use the same black-and-white palette and white accent (set the egui theme's background, panel, border, text, and button colors to the values above). The emergency block button keeps the danger color, is always visible in the top bar, and has no disabled state.
- Titles, status, numbers, and section labels are monospace; section names are small uppercase with wide letter spacing (`SECURITY`, `DEVICES`, etc.); cards have a 1px thin border; no shadow.
- The narrow left menu + right content structure is kept. Use the faint dot-particle texture only on the first screen, empty lists, and connection guidance; do not use it on security, approval, or confirmation-text screens.
- One task per screen: large title + one-line description + one primary button. Confirmation text, delay, and security guidance for dangerous operations stay as they are.

### Interactive animation (owner-specified, 2026-12-07)

The rule "motion is only a 150–200ms fade" above is extended as follows. These are motions that **respond to the hand**, not decoration.

- **Dot particle response**: On home, empty, and connection screens, the dot particles (hills/waves) respond to touch and drag — dots near the finger are gently pushed away or scattered, then slowly return to their places. Only a slow flow in response to horizontal swipe/tilt (the accelerometer is not used). The `Ticker` runs **only during interaction and while returning**; in the idle state no frames are drawn (battery). Slow ambient waves are drawn only 20 times per second (also on PC). Dot count cap (mobile ≤ 1,800); if 60fps cannot be achieved, reduce the dot count.
- **Micro-interactions (all screens)**: button press (slight shrink to 0.97 + 150ms), light haptic on tap (`HapticFeedback.selectionClick`), room tile selection and message bubble appearance (rises 8dp from below while fading, 200ms), status dot change (switches together with shape, not only color), screen transition (horizontal slide + fade 250ms), moving selection indicator for sidebar items, scroll-end damping.
- **Title effect**: On load, the faint word of a large title brightens once to the bright word (600ms, only once).
- **Conversation, approval, input, and security-text screens**: No particle background and no conspicuous motion. Only micro-interactions are allowed. **The approval sheet forbids any effect that hides the button delay or confirmation text or makes them appear quickly** (security indication comes first).
- **Accessibility and performance**: When the system "reduce motion" (「동작 줄이기」) is on, turn off particle response and movement effects and use only instant switching/fade. All effects use the tokens (duration and curve) in one place, `lib/ui/motion.dart`, and provide a setting that can be turned off on low-end devices (Settings > Display > "Motion" (「움직임」)). For the PC app (egui), particle response is only on hover/click; the rest uses transitions of 150–250ms at the level of `animate_bool`.

