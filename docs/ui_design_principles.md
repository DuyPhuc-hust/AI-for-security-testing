# Web UI design principles

Distilled from three open-source sources (copied unmodified under `third_party/ui-design-skills/`, see `THIRD_PARTY_NOTICES.md`): Anthropic `frontend-design` (Apache-2.0), `jakubkrehel/skills` (MIT), `ui-ux-pro-max` data (MIT).
The aim is to avoid the look of generated "AI slop". Rules marked **(tested)** are enforced by `tests/test_ui_design_rules.py`.

## Tells we removed
- Purple/blue gradient logo mark: the brand is now a plain monospace wordmark. **(tested: no gradients)**
- Small uppercase, letter-spaced section labels: sentence case headings. **(tested)**
- Shadows on every card: surfaces are separated by a 1px rule; shadow only on popover and dialog. **(tested)**
- Every container a card, every status a pill: policies are one bordered list with category groups; tags use a 4px radius, cards 10px, controls 6px.
- Decorative punctuation in copy (middle dots, em dashes, ▾): plain sentences. **(tested)**
- Several filled primary buttons per view: one filled action per view (AI recommend, New project, Save); Run and Upload are outlined.
- Default system font: IBM Plex Sans and Mono, shipped same-origin (the CSP forbids third-party fonts); Mono is used for ids and the wordmark.
- The red severity colour doubling as a "not ready yet" marker: a precondition that is not met (`needs design`, `needs source`, `missing`) now uses a neutral `req` badge, so red means one thing, a severe finding. One colour, one meaning.
- The browser's native file control, which leaks the OS locale (a Vietnamese "Chọn tệp" in an English UI) and ignores the app's button style: the real input is clipped and a styled label ("Choose file" / "No file chosen") stands in for it.
- An empty-state hero wedged between two sections of a populated screen: on the Policies tab, with no project, a compact prompt sits at the top instead of a full hero between the library header and the list.

## Rules kept
- Colour is tokens only; light and dark are both defined. Text pairs are at least 4.5:1, control borders at least 3:1. **(tested, both themes)**
- A status or severity is always a word, never colour alone.
- `:focus-visible` outline on every control; `prefers-reduced-motion` switches transitions off. **(tested)**
- Checkbox hit area is 24px (18px box plus 3px margin). **(tested)**
- Prose line length capped (72 to 78ch); numbers use tabular figures.
- Empty states say what to do next and give the button for it.
- No inline styles (CSP). Fonts are same-origin and must exist on disk. **(tested)**
