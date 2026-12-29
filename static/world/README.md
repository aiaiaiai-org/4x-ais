<!-- © 2026 aiaiaiai · aiaiaiai.org -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Pictures of the 0x1 world

What the 0x1 sign-in page (`auth.css`, `body.world-0x1`) and the Telegram
result page (`src/telegram_result/`) stand on. The service compiles the files
in and serves them at `/static/world/<name>`; the list is `WORLD_PICTURES` in
`src/page.rs`.

| File                         | Size      | What it shows                                                             |
| ---------------------------- | --------- | ------------------------------------------------------------------------- |
| `<city>-far.webp`            | 1080 wide | phones, held at the top edge: sky and the far bank, ends in open water    |
| `<city>-near.webp`           | 1080 wide | phones, held at the bottom edge: the embankment, fades in over the water  |
| `<city>-wide.webp`           | 2048×1280 | 40rem and wider: one panorama, cropped by `cover`                         |
| `kyiv-hologram.webp`         | 800×512   | the map under the panel, transparent; the city name is live text over it  |
| `petersburg-hologram.webp`   | 880×408   | the same for the Russian page, without a name                             |
| `avaia.webp`                 | 389×379   | the Avaia, transparent, with an empty visor: her face is drawn in CSS     |

The city follows the language of the page: Kyiv for Ukrainian and English,
Saint Petersburg for Russian.

## Where they come from

They are cut out of the owner's two mockups of this page. What the mockup's own
panel, fields and lettering covered was painted in, and the scenes were widened
past the mockup's edges, so those parts are an approximation and not a
photograph of either city. The coat of arms the Kyiv mockup shows on the map and
on the cloth is left out on purpose.

To replace one, keep its name and proportions. A picture of another size works
as long as the proportions hold, except that `auth.css` names the proportions of
the holograms and of the Avaia. Keep the far bank's lower edge and the near
one's upper edge on open water, or the seam between them shows on tall screens.
Every picture is decoration: it is hidden from assistive technology and never
carries words or an answer the page depends on.
