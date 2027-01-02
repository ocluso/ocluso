# Design system: the Mac app

How the app's pages are put together, and why. The code is `gui/Sources/Layout.swift` (measures and shared parts),
`Palette.swift` (colours, shapes) and `Theme.swift` (text sizes, page parts). `gui/check-contract.sh` fails on a gap, a
corner or a text size that is not in here.

## Three rules everything else follows

1. **It looks like what it does.** What can be pressed has a fill or an edge. What only says something has neither, or the
   quieter hairline. (Norman, *The Design of Everyday Things*: signifiers.)
2. **Near means together.** The closer two things belong, the smaller the gap. A reader sees the groups before reading a
   word. (Norman: mapping. Krug, *Don't Make Me Think*: a clear visual hierarchy.)
3. **The same thing looks the same everywhere.** One card, one button, one way to choose between a few. Nobody should have
   to wonder whether two looks mean two things. (Krug: every question mark adds to the load.)

## Gaps and margins

2, 4, 6, 8, 12, 16, 24, 32. No others. They are written as numbers; `Space` names what they mean.

| Points | `Space` | Between |
|---|---|---|
| 2 | `line` | a name and the line under it |
| 4 | | lines of one short text |
| 6 | `word` | an icon and its word |
| 8 | `near` | things side by side: buttons, a mark and its name |
| 12 | `row` | rows, cards in a grid; the inside of a button or a field |
| 16 | `box` | the inside of a card; one card and the next |
| 24 | `page` | the margin of a page, a sheet, Settings and the tabs above a page |
| 32 | `foot` | under the last thing on a page |

The larger the container, the wider its margin: control 12, card 16, page 24. The tabs, the headline and the cards start on
one line.

An indent that lines text up with the text above it is a sum of what stands before it (`16 + S(38) + 12`), not a number.

## Corners

| Points | `Corner` / `Palette` | On |
|---|---|---|
| 4 | `mark` | a tick box, a word in a box |
| 6 | `segment` | a chip, the chosen one of a few |
| 8 | `control` | a button, a field, a box inside a card |
| 12 | `card` | a card |

Inside another shape, the corner is the outer one less the gap: a segment's 6 is its group's 8 less 2. Bars in a chart have
their own small corners.

## Edges

| Colour | On |
|---|---|
| `Palette.separator` | cards, and the lines between their rows |
| `Palette.edge` | what can be pressed, chosen or typed in |
| `Palette.mint` | what is chosen, or has the keyboard |
| `amberEdge`, red at half strength | the card that needs you |

1 point at rest, 1.5 when chosen or focused (`EdgeWidth`). Cards have 1.5 too while Increase Contrast is on. A dashed edge
is an empty place: something to add, or something missing.

A line between rows is `Hairline`. In a card that is a list it runs from edge to edge; where the rows are inside the card's
inset, `Hairline(out: Space.box)` does that.

## Parts

| Part | Use | Notes |
|---|---|---|
| `.boxed()` | every card | `edge:` colours the one that matters |
| `ButtonFace` | every button with a face | see below |
| `.segmentGroup()`, `.segment(on)` | choosing one of a few | `SettingsChoice`, `Segments`, `ViewSwitch` and `Choices` are drawn with these |
| `.fieldBox(on:)`, `FieldLook` | every field in a page or a sheet | the toolbar's search has no edge, as its neighbours have none |
| `Hairline` | between rows | |
| `.page()` | every page | margins and the widest it gets |

### Buttons

| Role | Style to write | Look |
|---|---|---|
| The one to press | `MainButton()`, `MintButton()`, `HomeButton(strong: true)` | mint |
| Anything else | `MainButton(strong: false)`, `HomeButton()` | field colour with an edge |
| In a tight row | `PillButton()` | the same, 24 high |
| Can't be taken back, or stops everything | `DangerButton()` | red |
| Leaves the Time Machine | `BlueButton()` | blue |

28 high with 12 at each side; small ones 24 with 8. Buttons that stand together, as at the foot of a sheet, are one size.
Hover, press, focus and being off look the same on all of them. Text on a fill is at least 4.5:1 in both themes.

## What changes a whole page

Sits above the page, always in one place, and never at its foot: a control you find after scrolling past what it changes is
found too late. Where it has nothing to do it dims; it does not go, so nothing beside it moves.

## Colour

There is one set, `Palette`. `Theme`'s names are the same colours. Mint is the accent, amber needs you, red is refused or
stopped, blue is a new place or the Time Machine, green works. No colour is there for looks.

## Text

| Points | Weight | On |
|---|---|---|
| 24 | semibold | a page's headline |
| 17 | semibold | a section's title, a sheet's title |
| 13 | semibold | the label of a group, a card's name |
| 13 | regular | body; medium in a button |
| 11.5 | regular | secondary text, chips; medium in a small button or a segment; semibold for a state or over a column |

All grow with Settings › Appearance › Text size; only the toolbar stays. Nothing is smaller than 11.5, bold, in capitals or
letter-spaced by hand.

Monospaced is for a key's name, a command, a path or a host. In a sentence, `Said("…")` sets the key names in it, so a key
looks like a key wherever it is named. Give it the sentence's size and weight.

## Icons

SF Symbols only, besides the marks of services and agents. 10 points beside a word or in a control (chevrons, ticks), 13 beside
body text, 17 and 24 on their own. One symbol has one meaning:

| Symbol | Means |
|---|---|
| `house`, `folder`, `key`, `sparkles` | Home, Projects, Keys, Agents |
| `terminal` | the terminal, and nothing else |
| `bell` | an alert, a first use |
| `globe` | a host |
| `scope` | a decoy |
| `gearshape` | Settings |
| `rectangle.grid.1x2`, `chart.bar.xaxis` | a page as cards, or as a timeline |
| `clock.arrow.circlepath` | a command that ran |
| `exclamationmark.triangle.fill` | trouble: amber needs you, red failed |

A chevron goes on in the app, ↗ leaves it for the browser: `Onward("Show all 5")`, `Onward("Open page", leaves: true)`. An
arrow in a picture shows what moves where, and is no link. In a path through menus, ›.
