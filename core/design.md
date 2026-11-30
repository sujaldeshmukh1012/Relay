# RELAY | Product and UI Design Specification

**Document:** `design.md`  
**Version:** 3.2 (disaster-response vocabulary and framing; supersedes the wording in 3.1 wherever they differ). 3.1 (adds the Signal secondary color, plain-language rules, device/location data rules, the Mesh view and the embedded Pocket screens; supersedes 3.0 where they differ)  
**Targets:** Native iOS, native Android, ESP32-class embedded displays  
**Protocol baseline:** RELAY Core v1.0.0 / MIP-1, subject to the canonical repository  
**Status:** Production-oriented UI implementation specification; not evidence of release readiness, implemented features or a protocol amendment

## 1. Product direction

RELAY is a device-independent workspace for communication, evidence collection and distributed verification when conventional connectivity is unreliable or absent. Its defining capability is that a mission's unresolved verification computation can move between heterogeneous devices, be independently advanced, and later be reconciled using admissible evidence.

The product is not a chatbot, a generic messaging application or a network debugging utility. It is an operational tool that makes disconnected intelligence understandable and usable. The infrastructure should be largely invisible during ordinary use, but its behavior must be inspectable when something fails or when a researcher needs to demonstrate the protocol.

**Product name:** RELAY  
**Field application:** RELAY Witness  
**Embedded reference device:** RELAY Pocket  
**Research and diagnostics surface:** RELAY Lab  
**Product positioning:** Offline fieldwork and communication.  
**Product story (v3.2):** RELAY is a **disaster-response and rescue network**. Phones and small beacons connect directly to many devices over Bluetooth and pass information on to everyone on the team, with no internet and no mobile signal. The data on screen exists to show the network working (who is connected, what was shared, what each device holds), not to present research evidence. Every screen is written for a rescuer under stress.  
**Research description (Lab/About only):** Portable verification across disconnected devices.

Do not place taglines, marketing copy or repeated RELAY branding inside ordinary application screens. The product name appears at launch, in About and where needed for OS identification.

### Design goals

- Make the first meaningful action possible with minimal configuration: launch, grant necessary permissions, establish workspace trust, then participate.
- Make the same mission, evidence, verification result and delivery state recognizable across all three platforms.
- Work offline without an account, cloud service or AI model for core functions.
- Explain what is known, what remains unresolved, and what the user can do next.
- Make the difference between local storage, relay receipt and final delivery explicit.
- Keep manual evidence capture and ordinary communication usable when AI or connectivity fails.
- Demonstrate real infrastructure behavior without presenting technical diagnostics as the main product experience.

### Non-goals for the initial UI

No map dependency, social feed, mandatory cloud login, full-screen chat assistant, automatic emergency dispatch, safety certification, always-on mesh claim, unrestricted remote execution or simulated device connectivity. Do not implement controls for protocol extensions that do not exist in the frozen specification.

## 2. Source of truth and implementation boundaries

The canonical RELAY Core specification, registries, MIP-1 profile and golden vectors govern protocol semantics. This document governs presentation, interaction and information architecture only. If there is a conflict, the core specification takes precedence.

All three apps implement the same protocol independently. They share conceptual screen names, semantic tokens and user-visible states, not UI source code or pixel-identical layouts. Use SwiftUI on iOS, Jetpack Compose on Android and LVGL or the established board UI framework on embedded systems. Platform-specific adapters own Bluetooth, storage, permissions, cryptography, display and AI APIs.

UI components must consume runtime snapshots and events. They must not implement cryptographic validation, invent proof outcomes, derive object identifiers, mutate signed objects or independently resolve contradictions. The UI may format an outcome, but only the verifier can produce it. Never infer inference location from connectivity or infer delivery from a transport write.

MIP-1 uses both phones as BLE centrals and the ESP32 as a peripheral. A phone can exchange objects with the ESP32; the second phone can retrieve them during a subsequent authorized session. Do not imply direct phone-to-phone BLE, simultaneous multi-hop routing or background discovery beyond verified platform behavior. QR/file/peer AI/cloud controls are enabled only when implemented and allowed by the active protocol profile.

## 3. Production design system

### 3.1 Creative direction: precision in the field

RELAY should feel like premium professional field equipment translated into software: confident, tactile, composed and fast. The identity is **midnight ink, warm paper and electric cobalt, with signal teal as the secondary color** (v3.1). It must not look like a default Settings app, a generic SaaS dashboard, a sci-fi console or a generative-AI wrapper. Minimalism means fewer, better-designed elements, not an absence of visual character.

Use these existing product surfaces as visual and interaction references. Review the linked pages and available official screenshots before implementation. Borrow principles, not proprietary assets, exact screen copies or product-specific claims.

| Reference | Study | Apply to RELAY |
|---|---|---|
| [Linear Mobile](https://linear.app/mobile) and [Inbox](https://linear.app/docs/inbox) | Crisp hierarchy, compact issue rows, contextual actions | Mission list, activity, mission detail |
| [Things 3](https://culturedcode.com/things/) | Typography, generous but purposeful spacing, task grouping, focused actions | Home and evidence work queue |
| [Stripe](https://stripe.com/) | Confident ink/cobalt palette, deliberate contrast, editorial hierarchy | Brand system and featured mission surface; not marketing-site gradients |
| [Garmin Connect](https://connect.garmin.com/) | At-a-glance operational information and drill-down | Network readiness and embedded device status; avoid copying fitness gauges |
| [Signal message delivery](https://support.signal.org/hc/en-us/articles/360007320751-How-do-I-know-if-my-message-was-delivered-or-read) and [message details](https://support.signal.org/hc/en-us/articles/360054649071-View-Message-Details) | Familiar conversations and explicit delivery stages | Messages and receipt detail, using RELAY's own semantics |
| [Apple HIG](https://developer.apple.com/design/human-interface-guidelines/) | Native navigation, sheets, permission flows, accessibility | iOS shell |
| [Material Design 3](https://m3.material.io/) and [Compose components](https://developer.android.com/develop/ui/compose/components) | Adaptive native controls and navigation | Android shell |

**Signature visual language:**

1. A strong editorial header: 30–34 pt/sp title, confident semibold/bold weight, restrained secondary copy, generous top breathing room. Do not put a logo or marketing slogan in every header.
2. One featured mission or next-action surface on Home, with a midnight background, a short operational title, a clear next action and a compact proof preview. This is the visual anchor, not one of many equal dashboard cards. The featured surface exists only when there is real relevant work.
3. The **Proof Path**, a distinct, compact visualization of the actual requirement tree, is RELAY's recognizable product element. It appears in mission detail and in abbreviated form on the featured mission. It communicates dependencies, unresolved branches and corrections, not a percentage of safety or AI confidence.
4. Layered warm-paper surfaces, selective outlined or elevated containers, strong cobalt primary actions and simple line icons. Lists remain easy to scan but are grouped into intentional sections. Reserve saturated colors for actions and semantic state.
5. Use subtle motion to clarify navigation, real evidence acceptance and actual transfer progress. Do not animate imaginary connectivity or verification. Native OS materials and transitions are preferred.

**Visual composition rule:** one dominant focal point per screen; one clear primary action; at most one featured dark surface per light-mode screen; use small grouped panels only when they clarify related content. Keep secondary screens quieter than Home and Mission detail. Avoid generic bento dashboards, card nesting, pill overload, gradient blobs, neon glows, decorative charts, fake maps, AI sparkle icons, glassmorphism, stock photography, excessive corner rounding and marketing copy in the workspace. Native controls are the foundation; the custom identity comes from layout, typography, palette and the Proof Path, not from reinventing every button.

### 3.2 Semantic color tokens

Use a warm off-white main canvas and white content surfaces in light mode. Dark mode uses midnight navy rather than generic pure black. Cobalt is the action color, not a verification state. The featured mission surface stays dark in both appearances, with a visible border in dark mode. Native OS controls may use platform semantic colors when required for accessibility. Do not allow Android wallpaper-derived colors to override semantic states.

| Token | Light | Dark | Usage |
|---|---|---|---|
| `bg` | `#F5F4F0` | `#101725` | Main canvas |
| `surface` | `#FFFFFF` | `#182234` | Content groups, forms, sheets |
| `surfaceRaised` | `#EBEEF5` | `#243149` | Pressed/selected or subordinate surface |
| `divider` | `#DFE2E8` | `#344259` | Separators and decorative outlines |
| `controlBorder` | `#7A8394` | `#8290A6` | Required interactive boundaries |
| `textPrimary` | `#142034` | `#F4F6FA` | Main content |
| `textSecondary` | `#46536A` | `#B9C5D8` | Supporting content |
| `textMuted` | `#58647A` | `#A4B1C5` | Metadata and hints |
| `accent` | `#244EDB` | `#A7BAFF` | Links, selection, primary action |
| `onAccent` | `#FFFFFF` | `#14234F` | Text on accent fill |
| `accentSoft` | `#E8EEFF` | `#263963` | Selected controls, optional context |
| `hero` | `#14223B` | `#1C2D4A` | Featured mission surface |
| `heroText` | `#FFFFFF` | `#FFFFFF` | Featured title and primary copy |
| `heroMuted` | `#C0CDE4` | `#C0CDE4` | Featured metadata |
| `heroAction` | `#DDE6FF` | `#DDE6FF` | Featured action fill |
| `onHeroAction` | `#152952` | `#152952` | Featured action text |
| `supported` | `#166B48` | `#8BE0B2` | Supported outcome |
| `attention` | `#865000` | `#FFD28B` | Missing or stale requirements |
| `danger` | `#B2263A` | `#FF9EAC` | Invalid, blocked, destructive action |
| `conflict` | `#865000` | `#FFD28B` | Conflict, separately named/icon-coded |
| `info` | `#46536A` | `#B9C5D8` | Unsupported or informational |
| `signal` | `#0B8F8A` | `#52D6CC` | **Secondary color (v3.1).** Live radio link, mesh edges, active transfer, "carried" data. Never a verification verdict |
| `signalSoft` | `#DDF3F1` | `#143A3C` | Tinted background for signal-colored chips and icon plates |
| `heroSignal` | `#52D6CC` | `#52D6CC` | Signal color on the midnight hero surface (eyebrow text, progress, live ring) |

On the featured dark surface, use the dark-mode semantic foregrounds in either appearance. A state always includes text and an appropriate icon; color alone is insufficient. Use `accentSoft` for a selected filter or actionable context, not for a supported verdict. Avoid low-contrast gray text. Check text and interactive boundaries against their actual composited backgrounds; decorative separators need not be control borders. Use native high-contrast and reduced-transparency settings when applicable.

**Secondary color rules (v3.1).**

1. Cobalt (`accent`) remains the color of actions and selection. Signal teal (`signal`) is the color of **things that are live or in motion on the radio**: a connected link, an in-range device edge, the exchange step of a session, a bytes-moving transfer, data the device is carrying for others. If an element is not about the link, mesh or transfer, it is not teal.
2. Teal is **never** a verdict. Supported stays green, Incomplete/Stale/Conflicted amber, Blocked/Invalid red, Unsupported neutral. Teal and green must not appear side by side meaning the same thing; a supported mission never uses teal.
3. Use at most two teal elements per card. Do not tint whole screens or large areas teal. The midnight hero may carry one faint teal circle (at most 12% opacity, clipped to the card) as a brand mark; no gradients, glows or blurs.
4. Every teal state also carries text and an icon (color is never the only signal). Check teal text and edges for contrast on both `surface` and `hero`.
5. On the embedded display teal is used for the 3 px hero underline, the live-link status text, the link icon plate and the live step of the session checklist.

### 3.3 Typography, spacing and surface rules

Use SF system typography on iOS, the Android system sans-serif in Compose and a locally bundled legible sans-serif on embedded. No remote font dependency. Use tabular numerals for bytes, durations and measured values. Use monospace only for identifiers and exact expressions in technical detail. The personality comes from confident title weights and deliberate rhythm, not a decorative font. Sentence case for ordinary labels; a small uppercase `NEXT ACTION` or `ACTIVE MISSION` eyebrow is permitted on the featured surface only.

| Role | Mobile (pt/sp) | Embedded baseline (px) |
|---|---:|---:|
| Root screen title | 30–34, bold or native large title | 22–24, semibold |
| Featured mission title | 24–28, semibold | 20–22, semibold |
| Detail title | 24–28, semibold | 20, semibold |
| Section heading | 17–19, semibold | 16, semibold |
| Row/body | 16–17 | 16 |
| Secondary | 14–15 | 14 |
| Metadata | 12–13 | 12–13 |

Mobile typography scales with accessibility preferences. Embedded sizes are provisional for a 320x480-class display; verify actual resolution and physical legibility. Do not put essential information exclusively in metadata.

- Grid: 4-unit base, 8/12/16/20/24/32 spacing scale. Mobile horizontal inset 20 (16 on narrow screens); embedded 10–12. Sections 24–28 apart; tightly related elements 6–8 apart. Align text columns and trailing values consistently.
- Featured mission: 16–20 radius, 20 padding, content-driven height (approximately 200–240 logical units at default text size). No fixed height that clips accessibility text. Use a solid midnight fill, no image or gradient; allow the title and proof preview to provide the visual character.
- Grouped content: white/navy surface, 12–14 radius, 1-unit subtle outline, 12–16 padding where appropriate. Rows within groups use inset separators. Use no more than two visual surface levels; no card inside a card. A very subtle native shadow is permitted on the featured or floating surface only, not on every row.
- Lists: approximately 64–76 logical units for two-line rows, 44 pt / 48 dp minimum actionable target; grow for accessibility. A small 32–36 unit leading symbol plate is permitted for a mission category or device type where it aids scanning. No redundant icons on every text line.
- Buttons: prominent native filled cobalt primary button, 48–52 logical units minimum height, 10–12 radius for custom controls, semibold label. Secondary actions are native outlined/text buttons. On the midnight feature use `heroAction` / `onHeroAction`. One primary commit action per context. Do not duplicate toolbar actions with floating buttons.
- Icons: SF Symbols on iOS, Material Symbols on Android, simple locally bundled glyphs on embedded. Standardize semantic meaning, not exact artwork. Use 20–24 units, labeled unfamiliar controls. No emoji iconography.
- Motion: native navigation and sheet transitions; custom state transitions 150–220 ms maximum, only after actual state changes. Respect reduced motion; no artificial loading, shimmer or continuous animation. Haptics only after confirmed actions and where supported.

### 3.3a Signature component: Proof Path

The Proof Path is a compact, vertically flowing requirement tree. It is not a decorative progress meter. The full view uses actual logical groups, connectors, node states and readable labels; the featured preview uses up to three actual actionable nodes or groups plus an explicit remaining count if available. Never flatten OR alternatives into mandatory steps or imply that the display order is the execution order.

- A thin vertical connector and small state markers organize the tree. Supported nodes use check marks, unresolved nodes use open circles/question marks, blocked nodes use stop marks, conflicts use split arrows and stale nodes use clocks. Connectors are neutral; they do not imply a causal relation beyond the actual expression structure.
- Label logical groups `All required` / `One required` only when the operator truly has that meaning. Indent branches 12–16 units. For other operators, display their actual semantics in plain language. Deep or unsupported expressions use a bounded, expandable text representation.
- A requirement row opens evidence detail or the actual witness request. It is not a checkbox. A reopened node shows its new state and an explanation from the verifier. No celebratory animation or full-screen success effect.
- The summary shows a textual verification state, reason and scope. Optional counts must be derived from the runtime, explicitly scoped to displayed requirements, and must not be rendered as a percentage or global safety rating. If dependencies are missing, show that fact instead of guessing progress.
- Provide a linear accessible text representation of the tree, with group semantics announced by screen readers. Embedded uses the same symbols and labels with a single-level expandable list and no expensive custom canvas.

### 3.3d Disaster-response vocabulary (v3.2)

User-facing words are fixed by this glossary. Protocol and spec names are unchanged and appear only in Technical details (Lab) and in the specification.

| Protocol / spec term | Say in the app and on the board |
|---|---|
| mission, contract | **Site check** (one question rescuers need answered, e.g. "Is the shelter ready?") |
| evidence, evidence atom | **Field report** |
| candidate (AI output) | **Suggestion** (does not count until a person confirms it) |
| validate / invalidate | **Confirm / Withdraw** |
| workspace, authority | **Team, team organiser** |
| credential, provisioning blob | **Team invite** |
| signed object | **Item** (a report, message, site check or update) |
| mesh, peer | **Network, device** |
| in range / linked | **Nearby / Connected** |
| proof path | **What is needed** (checklist) |
| Met / Not met / Missing / Conflict / Stale | **Done / Not OK / Still needed / Disagree / Out of date** |
| Supported / Incomplete / Blocked / Conflicted / Stale / Unsupported / Invalid | **Ready / Waiting for info / Not ready / Reports disagree / Out of date / Can't check here / Problem with data** |
| sync, session | **Share updates, connection** |
| session steps Link, Identity, Trust, Limits, Contents, Exchange | **Connect, Verify, Trust, Get ready, Check what is new, Share updates** |
| store-carry-forward | **Passing on** (devices carry updates and hand them on when they meet) |
| relay ACK | "Handed to a device, which will carry it onward" (never "delivered") |
| diagnostics / Lab | **Technical details** |

Tabs on the phone are **Home, Network, Checks, Messages, More**. The board's rows are **Site checks, Connection, This device, Team**. The Home screen leads with the situation in plain words ("3 devices nearby", "Sharing updates", "Waiting to be passed on"), and every number says what it counts. The six-step connection progress and verdict mapping in 3.3b keep their structure; only the words change to the glossary above.

### 3.3b Plain-language rules (v3.1)

The product must be understandable by someone who has never read the protocol. Protocol vocabulary lives in **Lab/Diagnostics only**.

- Primary screens never show protocol names (HELLO, ATT, CBOR, COSE, inventory, credit, ACK types, state-machine names). They use the phrases below and offer the exact protocol name only inside a Lab/details disclosure.
- Every screen has one sentence that says what it is for. Every non-obvious number has a unit and a label that says what it counts.
- Every state has a title and a one-line meaning. Every failed or unavailable item says what the user can do.
- Words are real: `Verified` only after a signature and credential check; `Saved by a device` for a relay receipt, never `Delivered`; `Signal` for RSSI, never `Distance`.

| Protocol state | Say |
|---|---|
| connected / hello / version | Link open · Introducing devices |
| authenticating | Verifying identity |
| authenticated / authorized | Trusted |
| capabilities / limits | Agreeing limits |
| inventory exchanged | Comparing contents |
| transferring | Exchanging objects |
| closing / closed | Session ended |

A session is shown as a six-step progression: **Link, Identity, Trust, Limits, Contents, Exchange**. Completed steps are checked, the current step is marked, future steps are muted. The progression is derived from the real session state only.

| Verdict | Meaning line |
|---|---|
| Supported | Every requirement is met by accepted evidence. |
| Incomplete | Some required evidence is still missing. |
| Blocked | A requirement failed or a blocking condition applies. |
| Conflicted | Trusted sources contradict each other. |
| Stale | Evidence exists but is too old to count. |
| Unsupported | This device cannot evaluate part of the contract. |
| Invalid | The contract or data failed validation. |

Requirement values in the Proof Path read **Met / Not met / Missing / Conflict / Stale**, not true/false/unknown.

### 3.3c Device and location data (v3.1)

Screens may show real readings from the device the app runs on, in a **This phone / Device** card. Show only what the platform actually provides; never estimate or invent.

- **Phone card:** model identifier and OS version, battery level and charging state, Low Power Mode, thermal state, connectivity type (Wi-Fi, cellular, offline; RELAY itself never needs it), this device's short ID, and location.
- **Location:** `latitude, longitude`, horizontal accuracy (`± m`), altitude, speed, true heading and fix age, plus an optional place name. Location permission is requested **only when the user taps "Show my location"**, with a one-sentence reason. States: not requested, denied (offer **Open Settings**), waiting for a fix, live. Location is a display of the phone's own position. It is **never attached to evidence, messages or any signed object and never sent to another device** unless a later protocol version defines it and the user opts in per item. Place-name lookup is cosmetic and may need the internet; the screen must work without it.
- **Embedded:** show chip, Bluetooth address, CPU speed, internal chip temperature, uptime, free fast memory and lowest level since boot, extra memory, flash size, storage fill and firmware version. An embedded board without a GPS or battery sensor shows neither (no placeholder values).
- Readings that change (battery, uptime, memory, signal, ages) refresh live. Relative times ("12 s ago") re-evaluate every second on mobile and every two seconds on embedded.

### 3.4 Native component selection

| Pattern | iOS | Android | Embedded |
|---|---|---|---|
| Root navigation | `TabView`, `NavigationStack` | `Scaffold`, `NavigationBar`, `NavHost` | List-based launcher or fixed compact navigation |
| Text list | `List`, `Section`, `NavigationLink` | `LazyColumn`, `ListItem`, `HorizontalDivider` | LVGL list or bounded reusable rows |
| Create/edit | `Form`, `TextField`, `Picker`, native sheet | `OutlinedTextField`, radio/checkbox, native sheet | Focusable form rows, structured inputs |
| Search/filter | `.searchable`, native menu/picker | Search field and filter menu | Local filter only if hardware supports it |
| Action menu | `Menu`, `confirmationDialog` | `DropdownMenu`, `AlertDialog` | Compact menu or modal confirmation |
| Status/progress | Text, SF Symbol, `ProgressView` | Text, icon, progress indicator | Text, icon, bounded progress bar |
| Settings | Grouped `List`/`Form` | Grouped `ListItem` | Vertical settings list |

Prefer stable APIs available on the project's minimum OS versions. Do not copy provider example code without adapting to project dependencies. Navigation state, protocol state and drafts belong outside composable/view lifetimes.

## 4. Information architecture

### 4.1 Mobile navigation

Use five persistent bottom destinations (v3.1): **Home**, **Mesh**, **Missions**, **Messages**, **More**. Evidence capture is a contextual action inside a mission or via a specific witness request on Home, not a separate persistent destination. Transfers, Settings, AI and RELAY Lab are secondary routes. Use native navigation stacks and system back behavior. Preserve selected tab and scroll position when switching.

| Destination | Purpose | Child routes |
|---|---|---|
| Home | Workspace overview, next action, recent activity | Setup, relevant transfer details, infrastructure health, Settings |
| Missions | Verification work | Mission detail, evidence capture, witness requests, proof details, contract creation/import |
| Network (formerly Mesh) | Real devices around this phone, trust and links | Mesh graph, device list, device detail, carried-data panel, scan/connect/disconnect |
| Messages | Human communication | Conversation, compose, message delivery detail |
| More | Secondary routes | Add evidence, System (identity, workspace trust, startup checks), Lab (counters, event log, self-tests) |
| Settings (header) | Identity and policies | Workspace, appearance, privacy, AI execution, permissions, storage, infrastructure health, Diagnostics / Lab |

On tablets or larger Android displays, adapt to a navigation rail or split view. A mission list and selected mission can appear side by side. Do not require a tablet to access any core feature.

### 4.2 Embedded navigation

Use a compact, visually distinct launcher with a midnight header, a real readiness line and four labeled rows with simple device/function glyphs: **Missions**, **Network**, **Messages**, **System**. Use the shared cobalt accent and surface tokens; show a small real count or secondary state only when useful. Keep a Home/Back control in the header or footer and one primary action per screen. Avoid a tile grid; small displays use paged or scrolling lists. Do not assume a keyboard, camera, speaker, touchscreen or network adapter exists. Board profiles determine input method, display dimensions and supported controls.

Embedded users should be able to open a received mission, enter a bounded manual observation, execute the supported verifier, inspect the result and forward a capsule without a phone acting as their UI. If free-text entry is unavailable, use contract-defined structured choices, numeric controls and optional preconfigured message templates.

### 4.3 Connection status without dashboard chrome

On Home and Network, place one quiet, tappable secondary line under the workspace heading, such as `Nearby ready · No internet`. It opens Infrastructure Health. In ordinary screens, show a status line only when it materially affects the task, such as queued delivery or unavailable AI. Embedded may keep a compact link-status line because it may not have an OS status bar.

Never reproduce the OS status bar or add a persistent strip of colored chips. Do not show a generic `Connected` status without identifying the connection. Workspace, transport and internet remain independent runtime fields. A permission or storage problem affecting the current action is shown inline near that action; ordinary offline work does not require a warning banner.

## 5. Screen specifications

### S01. First launch and workspace onboarding

**Goal:** Reach a usable local workspace with minimal friction and explicit trust.

1. Show a small RELAY wordmark, brief functional setup copy and two actions: `Create workspace` and `Join workspace`. Offer local setup inspection without requiring membership.
2. Initialize persistent identity and check capabilities automatically. Display progress only for real operations. If initialization succeeds quickly, do not force a splash delay.
3. Explain why a necessary permission is requested immediately before invoking the OS prompt. Request camera only for a supported scan/capture action. Do not request location solely because the UI has a map concept; follow actual platform/transport requirements.
4. Join via a supported invitation mechanism, or create a workspace according to the core trust policy. Show workspace name/ID, authority identity fingerprint and requested access before acceptance. If the implemented profile does not support a given enrollment method, do not show it.
5. Present the local readiness summary: `Ready for local work`, `Ready to discover peers`, or a specific limitation and remediation. Continue to Home.

Returning trusted users bypass onboarding. Denied Bluetooth permissions do not prevent local mission inspection or manual capture where supported. Never auto-trust a discovered device. For the competition exercise, pre-provision a trusted workspace only through a documented setup path; do not embed production secrets or misrepresent pre-provisioning as automatic secure enrollment.

### S02. Home

**Goal:** Return to meaningful work immediately. This is the flagship visual screen.

**v3.1 composition (supersedes the order below where they differ).** 1) Status chips (workspace, Bluetooth, works offline) in one non-wrapping row. 2) One midnight hero whose content follows the real situation: **Live link** (title from the plain-language table, six-step progression, objects sent/received, data moved, handshake time, Disconnect), **Nearby** (count of devices in range, signal quality and dBm, Connect and sync), **Scanning**, **Ready / no device in range** (Scan), or **Join a workspace** when no workspace credential is pinned. 3) Needs attention (Bluetooth unavailable, storage nearly full, conflicting evidence, location off). 4) **This device holds**: four metric tiles (signed objects, missions, evidence records, objects waiting for a peer) and the time of the last sync. 5) **This phone** card (section 3.3c). 6) **Recent activity**: plain-language, real events with relative times, newest first.

Original description (retained for the featured-mission variant):

Use a native root toolbar with workspace name and Settings. Under the large `Home` title, show a concise actual readiness line (`Nearby ready · No internet`). Do not use a generic greeting. Arrange content as follows:

1. **Featured mission:** one midnight surface with `Active mission` or `Next action`, mission title, scope, textual verification state and a short actual reason. Include a compact Proof Path preview if supported, and one action such as `Continue mission` or `Record evidence`. Select the user's last active mission or an actual actionable witness request using a documented stable rule; do not invent urgency. If no mission is available, omit the surface or use a smaller functional setup panel with one real action.
2. **Needs attention:** compact grouped list of real witness requests, conflicts, failed transfers requiring intervention or blocking storage/trust issues. Use small state icons and concise supporting text. Omit when empty.
3. **Active missions:** two to five recent items with category symbol, title, scope and state; `View all` links to Missions. Avoid duplicated counters and progress percentages.
4. **Recent activity:** short chronological timeline of locally known events. Use a small neutral dot/line and timestamps; no invented activity. Allow detail drill-down.

Use the warm canvas and white grouped surfaces in light mode, navy layers in dark mode. The featured mission should be the strongest visual element, not the navigation bar. Preserve access to all four destinations. Task-specific capture belongs in the mission; message composition belongs in Messages.

```text
Home                              Settings
Exercise workspace
• Nearby ready · No internet

╭────────────────────────────────────────╮
│ ACTIVE MISSION                         │
│ Shelter resource check                 │
│ North shelter                          │
│ ◉ Incomplete · Power evidence missing  │
│ ✓ Capacity    ✓ Water    ○ Power       │
│ [ Continue mission                  > ]│
╰────────────────────────────────────────╯

Needs attention
╭────────────────────────────────────────╮
│ ○ Confirm backup power               > │
│   Shelter resource check               │
│ ────────────────────────────────────── │
│ ↗ Transfer waiting for a connection  > │
╰────────────────────────────────────────╯

Active missions                  View all
  Equipment inspection       Supported >
  Power assessment            Conflicted >

 Home       Missions       Network     Messages
```

All illustrative names, states and counts in this document are fixture examples only. Do not ship them in production stores. The three compact markers above refer to actual requirement groups, not a completion percentage.

### S03. Missions list

Use a large `Missions` title, native search, and a clear create action in the toolbar on capable devices. A single native segmented filter (e.g., All / Needs evidence / Supported) is permitted when it fits and maps to actual verifier states; additional filters belong in a menu. At large text sizes, use a menu rather than a clipped segmented control. Group active and archived missions where supported into clean content sections. Rows show a small category symbol plate if the domain is known, mission title, scope, short state label and optional actual update time. Keep the list scrollable, with stable ordering and a documented tie-breaker. No individual card per mission.

Mobile supports contract creation/import if implemented. Embedded supports receiving and opening compatible contracts. An unsupported contract remains visible with a specific reason and a forward option only if policy permits.

### S04. Mission creation and contract review (mobile)

Offer manual creation or AI-assisted drafting when available. Start with an operational question, then display the proposed entities, predicates, logical relationships, authorized sources, freshness requirements, coverage scope and blocking conditions. Provide a human-readable summary and an expandable exact contract view.

AI-generated contracts are drafts. Require the applicable authorized approval before activation. Display the contract version and scope after approval. Changes create a new version according to the core specification; do not edit an issued immutable contract in place. Unsupported fields or operators must be identified before activation, with no silent conversion.

Initial exercise template: shelter resource verification. Use synthetic/non-sensitive data. Explicitly label exercise mode; the result is not a shelter safety certification or emergency dispatch instruction.

### S05. Mission detail (primary product screen)

Order the content by operational importance:

1. Mission title, entity and scope; contract version in secondary text.
2. Verification summary: a compact, distinct grouped surface with a prominent state label, icon, concise reason and evaluation scope/time/freshness boundary. Use a neutral or lightly tinted surface, not a saturated success/failure banner. A dark featured summary may be used here instead of a second hero.
3. `Next evidence needed`: a focused action panel with the actual witness request and one cobalt `Record evidence` action. Multiple requests appear as grouped rows. Avoid duplicating the primary action in the toolbar.
4. `Requirements`: full Proof Path with human-readable logical groups, each obligation's state, relevant evidence references and expandable details. Preserve AND/OR relationships; alternatives are not all mandatory.
5. `Evidence`: recent admissible, candidate, conflicting, invalidated or expired observations, clearly distinguished.
6. `Proof and transfer`: capsule identity (short ID), missing dependencies, local availability and an `Exchange capsule` action where supported.
7. Activity/history: independent reductions, reconciliation and invalidations.

A supported mission must retain its evidence and scope details. It must not hide the requirement tree or imply that remote changes have been ruled out. If an invalidation reopens a requirement, update the inline summary and highlight the affected requirement with an explanation, not a generic failure banner.

Example layout (structural wireframe; use the tokenized surfaces and Proof Path above):

```text
< Missions                              More
Shelter resource check
North shelter · Contract v1

! Incomplete
Backup power evidence missing
Evaluated locally · Epoch 04

Next evidence needed
Confirm an authorized backup power source
[ Record evidence ]

Proof Path · Requirements
  All required
  ├─ ✓ Capacity confirmed
  ├─ ✓ Drinking water confirmed
  └─ One required
      ├─ ○ Generator operational
      └─ ○ Alternative power operational

Evidence (2)                         View all
  Water available                          >
  Capacity confirmed                       >

Transfer status
  Saved locally · Waiting for a peer        >

Activity                                  >
```

`Proof details` in More opens capsule ID, residual expression, dependencies and lineage. Do not make technical IDs prominent. Keep the action visible at its logical location, not as a duplicated floating overlay. The requirements are read-only states, not checkboxes that allow bypassing evidence collection.

The logical tree above is an illustrative exercise; actual state labels, source policies and reduction rules come from the canonical PROSP runtime.

### S06. Evidence capture

Open capture with the mission, entity and obligation already selected whenever possible. Provide only valid input types for the contract and available hardware: boolean, enumerated choice, integer/fixed-point quantity, text or supported attachment. Show units and allowed ranges. Provide explicit `Unknown` / `Unable to observe` actions where permitted; never map an unknown value to false or zero.

**Manual flow:** enter observation, review source and context, validate, confirm submission, display actual local acceptance/rejection. **AI-assisted flow:** enter text or supported media, choose an allowed execution route if needed, generate candidate fields, review/edit, confirm through the same evidence policy. AI output must never directly create an authoritative verification outcome.

Before confirmation, distinguish observation time from receipt time, and display uncertainty or missing time information if relevant. Keep drafts locally where permitted. If evidence fails validation, preserve editable input and show the exact actionable reason. After successful local submission, return to the mission and show any actual change in verification state. `Saved locally` does not mean synchronized.

### S07. Evidence detail and conflict resolution

Display observation value, units, source identity, source authorization, origin (manual/sensor/AI-assisted), confirmation status, observation time/epoch, scope, evidence ID and relevant dependencies. Full IDs and signature metadata live in an expandable technical section.

For conflicts, show the competing observations as consecutive labeled sections (side by side only on wide screens), with their respective sources and times. Do not choose a winner based on recency, UI order or AI confidence. Offer a witness request, correction or invalidation only when the user's authorization and the protocol allow it. Preserve historical evidence; a correction is a new object, not a destructive edit.

### S08a. Mesh view (v3.1, replaces the mobile Network destination)

**Goal:** show this phone's real neighbourhood of RELAY devices and what it is carrying, in terms a first-time user understands.

**Truth rules.** The Mesh view draws only devices this phone has actually **observed** (a Bluetooth advertisement) or **authenticated** (a session), plus workspace **members** known from credentials and marked as not seen. It is a viewpoint of store-carry-forward exchange, **not a routing map**: MIP-1 has no multi-hop routing, so no line may suggest a message travelling through several devices. Edges are real Bluetooth links only. RSSI is shown as **signal quality and dBm, never as distance**, and never moves a node. The registry of known devices persists on the phone and records first/last seen, sessions, verified sessions, bytes and objects sent/received/refused and the last close code; entries can be forgotten.

**Layout.** 1) Three tiles: linked now, in range, known devices. 2) **Your mesh** graph: this phone in the centre (dark disc, teal ring while a session is live), up to eight devices on a ring in a stable order (live, in range, then most recently seen). Edge styles: **live link** solid teal 3.5 pt; **in range** dashed cobalt; **seen before** dotted muted. A legend states the three styles. Tapping a node opens its detail. 3) **Devices** list with state chip (Linked / In range / Not in range), a Verified chip after a session verified it, signal bars and chevron. 4) **Carried by this phone**: signed objects stored, objects waiting for a peer, partly received transfers (resumable), storage used, and totals sent/received across sessions. 5) One explanatory paragraph: devices carry signed data when they meet; a phone can hand objects to a device and another phone can collect them later; no multi-hop routing.

**Device detail** (sheet): state header with the session progression when live; trust (Verified workspace member / Member on file / Not verified, with the reason trust is not yet established); roles from the credential in words; signal; last and first seen; sessions; objects sent, received, refused; bytes; last session end with close code; negotiated capabilities when live; device ID, the phone-local Bluetooth ID, the rotating advertised temp ID labelled unauthenticated, advertised capability bits; and the context action (Disconnect, Connect and sync, or Forget this device).

### S08. Network and peer discovery (superseded on mobile by S08a; still the embedded Link screen's reference)

Use a compact readiness surface with a device-type glyph, actual local role, Bluetooth state and current session status. Below it, use a native Bluetooth-style grouped list: `Nearby`, `Trusted / previously seen`, and `Incompatible` sections as relevant. Separate actual discoveries from historical devices. Do not add speculative network maps or decorative radar. A small session diagram is permitted only in session detail and must depict the actual observed link or explicitly historical transfer. Each peer row shows display name or short temporary identifier, a concise current session or trust status, and chevron or native detail affordance. Role, version, transport, signal and last observed time belong in peer details unless needed for immediate decisions. RSSI, if exposed, is labeled signal strength rather than distance.

Actions: `Discover`, `Connect` (or automatic reconnection when policy permits), `View capabilities`, `Manage trust`, `Exchange pending objects`. In MIP-1, phones discover the ESP32 peripheral; the ESP32 shows advertising state and connected/previous central sessions rather than pretending to scan for phone centrals. The UI must not display unobserved peers as nearby.

Peer detail shows negotiated version, roles, supported transports, frame/object limits, verification profile and optional inference capability. Hardware support and current availability are separate. Incompatible peers get a specific reason, not a generic connection failure.

### S09. Transfers and object exchange

Present a native file-transfer-style list grouped by `Pending`, `In progress`, `Received by relay`, `Delivered` (only if final-destination receipt exists), and `Failed/expired`. Display object type, short ID, intended recipient/audience if authorized, actual bytes transferred, last attempt and retry status.

Progress bars represent measured bytes/fragments only. When total size is unknown, use an indeterminate state. A completed transport write is not a durable receipt. Provide retry or cancel only if the protocol supports it, and explain whether cancel affects local scheduling or a remote object already received. On interruption, show `Stored locally. Waiting for another connection` if durable local storage is confirmed. Do not promise eventual delivery without a path.

Capsule exchange uses this same surface, with an optional protocol detail view. QR and file export/import are secondary actions only when implemented, supported and authorized.

### S10. Messages

Use a conventional messaging layout: list with name, latest message preview and timestamp; thread with modest incoming/outgoing bubbles, date separators, persistent composer above the keyboard and a single Send control. Use neutral incoming bubbles and cobalt or accent-soft outgoing bubbles with contrast checked. Use initials or device glyphs rather than remote avatar dependencies. No chat-assistant styling, streaming typing effect for AI, avatar gradients, or decorative chat cards. Messages are ordinary human-readable communication independent of missions. For outgoing messages show a compact footer or accessible receipt symbol with a text status, and provide Message details for full history. The supported labels are: `Saved locally`, `Queued`, `Transferring`, `Received by relay`, `Delivered` or an actual protocol failure state. Show destination/audience and timestamp where available. Do not imply read receipts unless supported.

Compose must remain available without internet if local storage and workspace authorization allow it. Embedded may use short text or preset messages when keyboard input is limited. Attachments are optional and must respect object limits and authorization.

### S11. Infrastructure health and Settings

Use two levels: ordinary Settings uses native grouped navigation rows (Workspace, Appearance, Permissions, Privacy, Storage, About); Infrastructure Health is a secondary diagnostic list of independent capabilities, not a global green/red health score:

| Check | Example values |
|---|---|
| Protocol | Version, active profile, compatible/incompatible |
| Identity | Initialized, missing, key unavailable |
| Workspace | Trusted, enrollment needed, authorization restricted |
| Bluetooth | Available, disabled, permission denied, unsupported |
| Discovery/session | Advertising, scanning, authenticated, disconnected |
| Internet | Reachable, unavailable, unknown |
| Cloud service | Reachable, unavailable, not configured, not checked |
| Storage | Ready, constrained, unavailable; measured free space if available |
| Verification | Supported profile, unsupported contract, unavailable |
| AI | Local, nearby peer, cloud availability separately |

Every failed check has a plain-language explanation and an appropriate action if available (open OS settings, retry, free storage, enroll). Do not require all checks to be green before local work can begin. Settings include workspace management, privacy/execution policy, permissions, storage, version and Lab. Key reset or workspace removal requires explicit confirmation and explains the actual effect on queued objects and trust.

### S12. Intelligence surface

AI is contextual, not the main navigation destination. No assistant tab, chatbot screen, AI branding, magic-wand icon, or decorative model badge. Use a secondary plain-text `Extract from note` or `Draft from description` action inside the applicable form. Render results as editable fields, with execution provenance in a quiet text row. Use it for mission drafting, observation extraction, follow-up wording and optional analysis of competing reports. Show the runtime-reported execution location on each completed inference: `On this device`, `Nearby trusted device`, `Cloud` or `Execution location unknown`. If the adapter cannot establish the actual location, do not claim one. Manual input is always available where the core permits it.

Before sending sensitive data off-device, display the destination and obtain authorization according to policy. A local-only request must never silently fall back to peer or cloud. An unavailable model shows `AI unavailable. Enter the observation manually.` AI responses are labeled `Draft` or `Candidate evidence` until accepted by the applicable evidence policy.

### S13. RELAY Lab (research and demo diagnostics)

Expose actual protocol events, not fabricated metrics. Mobile can show full diagnostics; embedded can show compact counters and recent events. Include:

- Local protocol version, implementation version and active profile.
- Canonical object IDs, capsule lineage, evidence dependencies and residual expression.
- Actual bytes transmitted/received, control overhead, retransmissions and measured transfer duration. Label measurement layer and scope; application payload bytes are not radio airtime.
- Golden-vector results with test category, build, run time and pass/fail/not-run status.
- Verification transition log: previous state, new state, triggering evidence/invalidation and affected obligations.
- Benchmark comparison, if measured: baseline, PROSP, dataset, network conditions, sample count and limitations. Do not show projected numbers as results.
- Export diagnostics where supported; redact sensitive payloads and private credentials by default.

Lab is accessible from Settings > Diagnostics only, not forced into ordinary screens. Use grouped value rows, tabular numeric alignment, simple native charts only for actual measured series, and a chronological log. No large KPI tile grid. Use `Not measured` for unavailable metrics and `Not tested` for unexecuted tests.

## 6. Shared component contracts

| Component | Required input from runtime | Behavior |
|---|---|---|
| `ConnectionSummary` | Workspace, transport, internet snapshots | Show independent readiness labels |
| `VerificationSummary` | Actual result, reason, evaluation scope/context | Explain current outcome and limits |
| `FeaturedMission` | Selected real mission, verifier state, available witness action | One featured surface; omit if no real work |
| `ProofPath` | Expression tree, evaluated node states, dependencies, reasons | Preserve branches; accessible text equivalent; no invented completion |
| `ObligationRow` | Expression node, state, evidence refs, supported actions | Preserve logical relationship and drill-down |
| `WitnessRequestRow` | Actual unresolved request and input constraints | Open prefilled capture or explain unsupported action |
| `EvidenceRow` | Observation, provenance, acceptance state | Show candidate vs accepted vs invalidated distinctly in grouped rows |
| `PeerRow` | Discovery/session record, trust, negotiated capabilities | Show only observed or explicitly historical peers |
| `TransferRow` | Transfer state, byte counts, receipt scope | Show actual progress and acknowledgment semantics |
| `InferenceProvenance` | Execution location and availability from adapter | Never infer route from internet state |
| `InlineError` | Protocol error ID, safe message, allowed recovery | Explain specific failure without leaking secrets |
| `EmptyState` | Actual absence of content and available actions | Provide one useful next action, no fake sample data |

These names are conceptual, not mandated class names. Use native component APIs. Each component must handle loading, empty, unavailable, error and populated states where applicable. Do not use random demo values in production state models.

## 7. State vocabulary and feedback

The labels below are presentation mappings, not new protocol enum values. Map them explicitly to the frozen registry; if a label has no corresponding runtime state, omit it or show it as explanatory text. Do not combine states in a way that changes verifier semantics.

| Verification presentation | Visual treatment | Explanation |
|---|---|---|
| Supported | Green + check | Declared requirements satisfied under the displayed evaluation context |
| Incomplete | Amber + question | Required evidence or dependencies missing |
| Blocked | Red + stop | Admissible blocking evidence or failed requirement, per contract |
| Conflicted | Amber + split arrows | Unresolved contradictory evidence |
| Stale | Amber + clock | Required freshness no longer established |
| Unsupported | Neutral + info | Device cannot evaluate the relevant semantics |
| Invalid | Red + x | Object or computation failed applicable validation |

Keep transport, trust, storage, inference and verification states separate. A supported result can exist on an offline device; an authenticated session can exist while verification is incomplete. A candidate observation can exist while its mission remains unresolved. A queued object can exist while Bluetooth is unavailable.

Use inline feedback for persistent issues, snackbars/toasts for short confirmations, and modal dialogs only for authorization, destructive actions or critical decisions. Avoid repeated permission prompts or repeated error popups during reconnect attempts. Display an actionable next step whenever the runtime exposes one.

## 8. Core end-to-end user journeys

### A. First contact

Launch -> automatic checks -> workspace enrollment -> permitted discovery -> authenticated compatible session -> object inventory exchange -> durable receipt. If discovery or authentication fails, preserve local work and show the specific failed step. Reconnection is automatic only within trust policy and actual platform capabilities.

### B. Disconnected mission execution

Open mission -> inspect missing requirement -> capture structured evidence -> review and submit -> local verifier reduces the computation -> capsule is durably queued -> exchange when a trusted compatible peer is available. Internet is not required for the core path. AI is optional.

### C. Sequential three-device transfer (MIP-1)

Phone A creates or imports a mission and sends the capsule/dependencies to ESP32 -> ESP32 durably receives and independently records/reduces a compatible observation -> Phone A disconnects -> ESP32 retains its state, including across reboot if tested -> Phone B connects and retrieves authorized objects -> Phone B verifies/reconciles them. Show matching object IDs in Lab and actual per-device verification outcomes. Do not imply direct phone-to-phone radio transfer.

### D. Invalidation and recovery

Receive authorized invalidation/correction -> runtime reopens affected obligations -> mission status and reason update -> next witness request appears -> user collects replacement evidence -> verifier reevaluates under the applicable context. If a device is disconnected from new invalidations, show its last evaluation context, not guaranteed global freshness.

### E. Hybrid AI with fallback

Mobile user drafts a mission using supported cloud inference -> captures an observation with actual supported on-device inference when available -> reviews candidate fields -> submits through normal validation. If the model is unavailable, manual capture works. Peer inference is shown only when the extension and authorized peer are actually available. No cloud dependency in the core path.

## 9. Embedded reference layout

**v3.1 Pocket screens (320x480 portrait, light tokens, LVGL).** Home = midnight hero (eyebrow `RELAY POCKET`, title from the plain-language table or `Needs setup` / `Fault`, one line with workspace short ID and uptime, 3 px teal underline) + optional **Needs attention** row + a 2x2 tile grid (**missions, evidence records, objects stored n/48, time since last object**) + a grouped list **Missions, Link, Device, Workspace** + footer `Bluetooth LE only. Internet is never used.` A Messages row is omitted until the board implements messages (omit, do not fake). **Missions**: one row per contract with short ID, verdict label with glyph and color, and the verdict meaning line; header summarises counts; states the true total when the list is capped. **Link**: six-step checklist (done, now, pending), Bluetooth state (the board never scans), verified phone ID, signal quality with dBm, packet size, objects saved/refused this session. **Device**: device ID, Bluetooth address, chip, CPU speed, chip temperature, uptime, fast and extra memory, flash size, storage (objects and log fill with an honest note that there is no compaction), firmware version and build date, node state. **Workspace**: trusted state, workspace ID, authority, policy epoch, member count and a member list with roles in words; when not provisioned it shows the setup steps instead. Live screens (Home, Link, Device) refresh every 2 s; others redraw only on a real change; scroll position is preserved. Fonts: 12 / 14 / 16 / 20 / 24 px Montserrat; touch rows at least 60 px, back target 120x44. Use only ASCII punctuation in strings (the bundled fonts have no middle dot or arrows).

The reference layout is portrait and adapts to the actual board profile. A 320x480 canvas is an illustrative design baseline; verify resolution, rotation, touch mapping, font memory and usable display area on the physical board before finalizing. Support a landscape layout if the board requires it. Do not hard-code LCD controller or pin configuration in the UI layer.

```text
+------------------------------+
| Home                 Settings|
| Nearby ready · No internet   |
|------------------------------|
| Missions                   > |
| 1 needs evidence             |
|------------------------------|
| Network                    > |
| Advertising                  |
|------------------------------|
| Messages                   > |
|------------------------------|
| System                     > |
|------------------------------|
| 2 objects queued locally     |
+------------------------------+
```

Use a compact midnight header, a single grouped navigation list with small leading glyphs and trailing affordances, and one contextual cobalt action when needed. Keep the same RELAY visual identity without oversized icon tiles, gauges or a custom tab bar occupying a large fraction of the display. On the compact reference board keep at most one persistent header and one contextual footer. Support optional button/encoder navigation with visible focus and explicit Back. The layout may scroll vertically; never shrink text to fit all entries. If the device has no display, equivalent runtime features remain available via its platform adapter, not an invented visual interface.

Mission view: title and scope, compact verification surface, simplified Proof Path, one next obligation, structured capture button, exchange/queue action, Back. Use solid fills and small glyphs rather than shadows or alpha-heavy effects on embedded. Long evidence lists scroll or paginate. Full hashes and verbose logs are secondary. Use partial redraws and bounded list sizes; avoid heavy animation, large image assets and unnecessary framebuffer allocations. Do not block the UI thread/task during BLE, flash writes, cryptographic validation or proof evaluation. Use the established platform concurrency model and safe event dispatch. On boot, show recovered mission/queue state only after storage recovery completes.

## 10. Accessibility and field usability

- Support native screen-reader labels, logical focus order, scalable text and accessible action names on mobile. Do not announce every radio polling update.
- Target WCAG AA text contrast (4.5:1 normal text, 3:1 large text) and test actual rendered states, including disabled and error controls. Color tokens alone do not establish conformance.
- Use icons plus text for status, explicit units for quantities, and short plain-language labels. Avoid gesture-only controls and tiny icon-only actions for critical operations.
- Support one-handed use, interrupted sessions, poor connectivity and rapid return to the active mission. Preserve draft input where safe.
- Embedded: validate legibility in actual lighting, touch accuracy, button/encoder alternatives where available, and responsiveness during active transfers.
- Respect safe areas, system navigation, keyboard insets and reduced-motion settings. Avoid clipping long localized labels; initial English UI is acceptable, but externalize user-facing strings.

## 11. Implementation priorities

### P0: competition and research demonstration

1. Native launch, identity/readiness, trusted exercise workspace and platform permissions.
2. Home, Network and transfer queue with actual MIP-1 session/object events.
3. Missions list/detail, manual structured capture, actual bounded verification and capsule exchange on all three devices.
4. Sequential phone-to-ESP32-to-phone transfer and persistence; visible proof reduction and targeted invalidation.
5. Mobile AI-assisted mission/evidence workflow with actual supported Firebase hybrid inference and required App Check configuration for the competition; manual fallback remains independent.
6. Basic Lab with object IDs, test results, actual transfer metrics and verification transition log.
7. Messages and recovery/error states for implemented core communication.

Prioritize the complete vertical slice over broad navigation coverage. Native light/dark theme handling and actual functional recovery states are baseline UI quality, not optional visual polish. If an optional capability is not implemented, omit its action or label it unavailable with a reason; never substitute a fake success. Validate Firebase device/model availability early in parallel with BLE work. Do not claim a completed three-device demo until physically tested.

### P1: after P0 is functional

Additional mission templates, expanded contract editor, QR/file exchange where specified, authorized peer inference, richer benchmark views, adaptive tablet layouts, expanded localization and additional board profiles. Do not implement protocol extensions solely to satisfy a UI mockup.

## 12. UI acceptance checklist

A release candidate must be assessed against actual runtime behavior:

- [ ] (v3.1) Teal is used only for live link, mesh, transfer or carried data and never for a verdict; every teal state has text and an icon.
- [ ] (v3.1) No protocol vocabulary on primary screens; the six-step session progression and the verdict meaning lines match section 3.3b.
- [ ] (v3.1) The Mesh view shows only observed, authenticated or credential-known devices, labels each correctly, never converts RSSI to distance and implies no multi-hop routing.
- [ ] (v3.1) Location is requested only on user tap, handles denied/restricted/no-fix, and never enters a signed object or leaves the device.
- [ ] (v3.1) Every number on the Home, Mesh and embedded Device screens is a live reading or a persisted real count; no placeholder values for sensors the device lacks.
- [ ] First launch and returning launch work without internet for mandatory core functions.
- [ ] Identity, permission and storage failures have distinct, actionable states.
- [ ] Workspace trust is explicit; discovery does not automatically authorize exchange.
- [ ] All three shells expose the same mission and evidence semantics for equivalent inputs.
- [ ] Mobile and embedded role-specific Network screens match MIP-1 behavior.
- [ ] An offline user can inspect missions, capture admissible manual evidence and see actual local verifier output.
- [ ] OR alternatives, blocking evidence, missing dependencies and conflicts are displayed without semantic distortion.
- [ ] A supported result displays its evaluation context and does not imply global freshness or physical safety.
- [ ] Relay receipt and final delivery are distinguishable; interrupted transfers do not show false completion.
- [ ] Reboot/relaunch recovery shows actual persisted state.
- [ ] AI candidate review, actual execution location and privacy restrictions are enforced; manual fallback works.
- [ ] Invalidation visibly reopens affected obligations based on runtime output.
- [ ] Lab counters, object IDs, benchmarks and test outcomes are measured or explicitly unavailable.
- [ ] Screen-reader/font-scaling checks on mobile and physical touch/readability checks on embedded are performed.
- [ ] No unsupported action, simulated connection, fake benchmark or unverified success claim appears in the release UI.

Record each item as passed, failed or not tested, with build/device details. Unit tests and golden vectors do not replace physical UI/interoperability tests.

## 13. Production interaction contract and quality gates

The design is not complete because the happy-path screenshot looks good. Every shipped action and screen must work with real persisted state, interruption, permissions and unsupported hardware. This section takes precedence over any illustrative wireframe.

### 13.1 Navigation and action rules

- Keep four mobile root destinations visible and stable: Home, Missions, Network, Messages. Preserve each destination's stack, scroll anchor and search state while switching. Use native Back, swipe-back where supported, and Android back handling; do not invent universal gestures.
- Place Settings in the Home toolbar, with consistent access through the workspace menu if available. Do not create extra top-level AI, system, transfer or Lab tabs. All secondary routes must have a clear way back.
- Use native sheets for short tasks and full screens for multi-step contract editing. No modal inside another modal. Confirm dismissal only when it would lose unsaved work; preserve safe drafts where possible.
- All create/send/submit actions have a pending state keyed to the actual operation. Prevent accidental duplicate submission; UI retries must respect protocol idempotency and immutable objects. Do not tie a spinner to Bluetooth availability alone.
- No dead controls, placeholder menus, unimplemented tap targets or UI-driven protocol changes. Keep primary destinations even if empty, and explain missing optional features where relevant. Do not expose extension toggles that cannot work in MIP-1.

### 13.2 Screen state matrix

| Surface | Normal | Empty / first use | Interrupted / error | Recovery |
|---|---|---|---|---|
| Home | Local tasks and activity | No missions; one valid next action | Local store unavailable; no false counts | Reload recovered store |
| Missions | Cached actual mission list | No missions / no matching search | Unsupported contract or missing dependencies | Import/request through permitted path |
| Evidence entry | Contract-defined form | Unfilled; no default positive observation | Validation rejected, AI unavailable, session interrupted | Retain permissible draft; manual entry/retry |
| Network | Real discovery and sessions | No observed peers | Bluetooth off, permission denied, incompatible, auth failure | Specific remediation, reconnect only under policy |
| Transfers | Durable queue and actual receipts | No transfers | Link interruption or storage exhausted | Wait/retry if allowed; keep confirmed data |
| Messages | Local history and composer | No conversations | Message saved but not delivered, invalid audience | Preserve draft, retry only permitted delivery |
| Diagnostics | Actual metrics and test run results | Not measured / not tested | Metric source unavailable | Show explicit scope, refresh actual source |

Loading placeholders are permitted only when a data load is truly pending; never use an indefinite skeleton for an ordinary offline state. Show recovered content immediately when possible, then refresh its independent state. An unknown value is not zero. Do not reconstruct missing protocol facts from the last UI screen.

### 13.3 Microcopy and feedback

| Avoid | Use |
|---|---|
| AI-powered intelligence engine | Omit; name the action instead |
| Generate with AI magic | Extract from note |
| 100% verified / shelter safe | Supported under displayed scope |
| Offline mode activated! | No internet |
| Mesh online | Nearby link ready, or actual session state |
| Successfully synced | Saved locally / Received by relay / Delivered (as proven) |
| Error 0x... | Specific explanation; code in Details |
| AI confidence 95% | Candidate evidence; review required |
| All checks passed | Show actual conformance category and result |

Use a standard confirmation toast/snackbar only for transient feedback such as a saved observation. Keep persistent conditions next to the relevant content. Use alerts only for significant decisions or failures that require immediate user action. Destructive operations disclose their precise local and remote effects. Never label a signed object as encrypted unless validated confidentiality exists.

### 13.4 Performance and lifecycle

- Restore last valid local state on cold launch/reboot before displaying mission or transfer counters. Set a provisional target of usable local content within 2 seconds on reference mobile devices with a small dataset; measure actual p50/p95 on physical hardware. Do not add startup animation to mask a slow path.
- Keep UI input responsive during BLE, signatures, flash transactions and inference; render UI from immutable snapshots/events. Background/foreground transitions must reflect actual platform session restrictions. Do not guarantee background execution.
- Use lazy/recycled rows, stable object keys, bounded retained logs and incremental updates. Do not re-render the entire mission or embedded framebuffer on every received fragment. Coalesce noisy telemetry; do not hide terminal state changes. Measure peak embedded memory and interaction responsiveness rather than assuming budget compliance.
- Preserve in-progress drafts and selected mission where permitted. Switching workspace must clear previously selected objects and cancel or isolate outstanding view tasks appropriately; never expose another workspace's data in the current list.
- Use local resources and no required remote fonts, icons, avatars or analytics. All ordinary navigation must work without network access. Keep optional cloud features explicitly separate.

### 13.5 Design review and release evidence

Before implementation, agents must write a short platform UI plan listing exact routes, chosen native components, the runtime source for each field and the actual commands behind each action. Capture conflicts in the shared issue log; do not edit core to satisfy a visual choice.

For review, collect actual screenshots (not generated mockups) of Home, Missions, Mission detail, Evidence capture, Network, Messages and Settings. Include light and dark mode, narrow screen, large text, no internet, permission denied, empty workspace, conflicting evidence and interrupted transfer. On embedded, include physical panel photographs and focus/touch checks. Synthetic preview fixtures are allowed only in isolated debug previews/test targets; they must not populate an application release store.

Acceptance gates:

- [ ] Native navigation and system Back/keyboard behavior verified on real devices.
- [ ] One clear visual focal point; no generic dashboard card grid, global AI UI, fake data or duplicate navigation chrome in screenshots.
- [ ] Both mobile appearance modes, accessibility text scaling and actual text/control contrast tested.
- [ ] One clear primary action on each task screen; no inaccessible or ambiguous control.
- [ ] Readable embedded UI tested at actual resolution and physical size, including active transfer.
- [ ] Real runtime fields and commands bound on every route; unavailable extensions omitted or accurately described.
- [ ] Local state, drafts, delivery semantics and errors remain correct after interruption and relaunch.
- [ ] Platform signing/build configuration, permission explanations, privacy disclosures and security review checked before public distribution.
- [ ] Physical cross-device tests, release-path tests and known limitations documented separately from screenshots.

A production-oriented design specification is not proof that a build is production-ready. Public use with sensitive or safety-critical data requires additional security, privacy, reliability and domain review. If deadlines prevent a gate from passing, label the build a prototype and record the gap explicitly.

### 13.6 Visual quality review (v3.0)

Before accepting a platform UI, compare actual screenshots of the same synthetic exercise on iOS, Android and the embedded panel. The screens should be recognizable as RELAY without requiring identical native chrome.

| Screen | Focal point | Secondary treatment |
|---|---|---|
| Home | Midnight featured mission with actual next action | Warm canvas, grouped attention rows, activity timeline |
| Missions | Large title and searchable mission list | Category glyphs, restrained state labels, native filter |
| Mission detail | Verification summary and Proof Path | Evidence list, transfer history, one primary action |
| Capture | Observation form and confirmation | Context header, structured native controls, contextual extraction |
| Network | Actual device readiness and active session | Grouped discovered/trusted device list |
| Messages | Conversation content | Familiar bubbles and honest receipt text |
| Embedded | Compact status header and next actionable requirement | Solid colors, simplified Proof Path, large touch targets |

Reject a build if it resembles an unstyled settings screen everywhere, if the Home focal point is lost among equal cards, if the Proof Path is reduced to a generic progress bar, or if the visual treatment hides verification uncertainty. Do not require pixel parity across OSs. Compare content hierarchy, spacing rhythm, semantic colors, action placement and state clarity instead.

Implement the visual identity in shared per-platform theme tokens first, then reusable featured mission, grouped section, Proof Path and state row components. Apply them to the complete functional vertical slice before polishing secondary routes. Do not introduce a new UI dependency merely for shadows, animation or icons. Verify real device screenshots, not just generated previews. If a reference board cannot afford an effect, omit the effect rather than compromise responsiveness or correctness.

## 14. Implementation handoff

Place this file at the root of the RELAY implementation workspace as `design.md`. Every platform agent must read it alongside the pinned core specification before building screens. Implement native UI components against actual runtime interfaces and events. Keep the core specification read-only; report any discrepancy in a shared issue log rather than redefining protocol behavior in the UI.

**Decisions made in v3.1 (2026-11-30):** added the Signal teal secondary color with strict rules; introduced plain-language mapping tables and moved protocol names to Lab; added device and location readings with consent and privacy rules; replaced the mobile Network destination with the Mesh view (real observed/known devices, store-carry-forward, no routing claims); moved Evidence, System and Lab under More with a contextual Add evidence action in Missions; defined the embedded Pocket screens (Home tiles, Missions, Link, Device, Workspace) and removed the Messages row until implemented. Built and compile-checked on iOS (simulator) and ESP32 (PlatformIO); visual review on hardware is still required.

**Decisions made in v3.0:** retained the four mobile destinations and embedded navigation semantics; introduced the midnight/ivory/cobalt palette, one featured mission surface, a signature Proof Path, more expressive typography, selective grouped surfaces and a matching embedded identity. Retained native controls, contextual AI, secondary research diagnostics and all protocol constraints. These are product design decisions, not changes to the infrastructure.

**Open validation:** the actual frozen core repository and platform implementations were not inspected when writing this brief. Product references are design inspirations and links for implementation review, not a new pixel-level audit of installed apps. No production UI has been built or tested by this revision. Exact registry mappings, supported enrollment/transport extensions, hardware display geometry, Firebase model availability, accessibility, physical interoperability and measured research results must be verified against the implementation. The proposed research contribution and patentability remain unvalidated. Use synthetic or otherwise authorized non-sensitive exercise data until the security and privacy profile is independently reviewed.
