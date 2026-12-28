---
name: patchouli-1-12-2
description: >-
  Use when authoring, editing, or auditing Minecraft 1.12.2 Patchouli guidebook
  files (patchouli_books/ book.json, categories, entries, macros, recipes, UV
  images), including during broad modpack audits.
---

# 1.12.2 Patchouli Guidebook Rules

## 1. Formatting & Rendering Gotchas (Unicode Font)
- **Never put punctuation immediately after `$()`**: `\$\(\)[.,:;!?)\]]` (especially `$():`, `$().`, `$(),`, `$())`) splits the `Span`/`Word` draw call at `$()` and causes a 1px kerning overlap in Patchouli 1.12.2's Unicode font renderer (default `use_blocky_font: false`).
  - **Fix:** Place punctuation **inside** the formatting tag (`$(item)Chem Bath:$()`) or separate with spaces/em-dashes (`—up to $(thing)4,096 RF/t$()—`).
- **Keep parentheses on the same side of formatting boundaries**: Avoid `(foo $(thing)bar)$()`.
- **Balance all macros**: Ensure formatting tags (`$(bold)`, `$(l)`, `$(o)`/`$(italic)`, `$(k)`, `$(m)`, `$(item)`, `$(thing)`, `$(0)`–`$(f)`, `$(#xxx)`/`$(#xxxxxx)`) close with `$()`/`$(reset)`/`$(clear)` (note `$(n)` and `$(c:...)` do not exist in Patchouli 1.0-20), `$(l:...)` closes with `$(/l)`, and `$(t:...)`/`$(tooltip:...)` closes with `$(/t)`.
- **`image` page UV crop (`PageImage.render()`):** Patchouli 1.0-20 calls `GlStateManager.scale(0.5f, 0.5f, 0.5f)` and `drawTexturedModalRect(..., 0, 0, 200, 200)` (UVs divided by `256`), sampling only `0..78.125%` (`(0,0)..(400,400)` of a `512×512` PNG). Pack `512×512` artwork inside `(0..399, 0..399)` centered at `(200, 200)` with transparent `400..511` right/bottom margins.
  - **Custom plate art tips:** Aim for balanced `~1:1` silhouettes (narrow `<50%`-width subjects look starved next to circular emblems); check visual center of mass as well as bbox center; avoid ribbon banners when forbidding text (or request filigree inside them).
- **Blocky font wrapping (`"use_blocky_font": true`):** `BookTextRenderer` hardcodes `width = 116px` (`lineHeight = 9`). Blocky font is ~1.4–1.5× wider than Unicode (`bold` adds `+1px`/glyph). Verified in-game safe limits for `use_blocky_font: true`:
  - `book.json` `"name"`: `<= ~18–20` chars (longer titles spill past the banner); `"landing_text"`: `y=43..155` (`112px` max—keep `~180–200` chars with minimal `$(br2)`).
  - `text` page 0 (with entry header): `<= 13` rendered lines; later untitled `text` pages: `<= 16` lines.
  - `image` caption: `<= 3` lines (`~55–60` chars); double-recipe `crafting` caption (`start_y=137`): `<= 2` lines; `spotlight` caption: `<= 8` lines.
  - (Both `BookTextParser.parse()` and `BookTextRenderer.render()` toggle `setUnicodeFlag(true)` when `use_blocky_font` is `false`; only `BookTextParser.<init>` reads `spaceWidth` beforehand, affecting `$(li)` `spacingRight`.)
- **1.12.2 (Patchouli 1.0-20) page schema**: Every entry must have a non-null `"pages"` array; every page must be a JSON object with an explicit **unprefixed** `"type"` (`text`, `crafting`, `smelting`, `image`, `spotlight`, `empty`, `multiblock`, `link`, `relations`, `entity`, `quest`). Bare string pages, missing/null `"type"`, and `patchouli:`-prefixed types are 1.16+ features that crash or silently drop pages in 1.0-20.
- **Respect page budgets**: Keep `"text"` pages under **~380 plain characters** (tags stripped) and at most **5–6** `$(li)` bullets per page (non-text pages like `crafting`, `spotlight`, and `smelting` hold less text—keep captions under **~220 plain characters**). Split dense sections across `Title 1` / `Title 2` pages to prevent GUI clipping.
- **Keep category titles short**: Keep `categories/*.json` `"name"` values **<= 22 characters** so they do not touch or overlap the center book spine.
- **Balance entry page counts:** Odd page counts render a blank wireframe cube on the trailing right-hand page; split/combine pages to even counts where practical.
- **In-game reload scope (`GuiBookLanding`):** **Shift + Click** the bottom-left pencil icon (`GuiButtonBookEdit`) to reload `categories/` and `entries/` live; it does **not** re-read `book.json` (`name`, `landing_text`, `use_blocky_font`, `book_texture`) or textures. Use **F3 + T** to reload PNGs in an existing `resources/<domain>/` folder (`DirectoryResourcePack` reads files fresh from disk); a new top-level `resources/<domain>/` folder or `book.json` edit requires a full Minecraft restart.
- **Write to be read**: Prefer short, vivid in-world prose mixed with 2–4 clean bullets over dry spec-sheet fragments, while keeping every exact number, item, and recipe accurate.
- **Consistent units & plain-English prose**: Standardize energy units across entries (`RF` / `RF/t`, avoiding mixed `FE`/`RF`), and replace raw OreDict/config/item IDs (`plateSilicon`, `produceSilicon=false`, `re_silicon`) with player-facing names.

## 2. Recipe, Item & Link Rules
- **`crafting` (`recipe` / `recipe2`):**
  - `crafttweaker:<name>` must match an active `recipes.addShaped("<name>", ...)` / `addShapeless` in `scripts/**/*.zs` (not later removed by `removeByRecipeName` or `recipes.remove`).
  - `<modid>:<path>` must exist in `assets/<modid>/recipes/<path>.json` inside the mod `.jar`, or be code-registered (e.g., `AutoRegLib` `RecipeHandler` -> `akashictome:tome`).
- **`smelting` (`recipe` / `recipe2`):** Patchouli 1.12.2 `PageSmelting` passes `"recipe"` / `"recipe2"` as an **input** `ItemStack` string (`modid:item:meta`) to `FurnaceRecipes.getSmeltingResult()`. Verify that exact smelting recipe is active.
- **`crafting`, `spotlight` (`item`) & `icon`:** Verify exact `modid:item:meta` exists in the mod `.jar` or ContentTweaker script, and confirm displayed items have a standard `models/item/` or `blockstates/` JSON. Custom-renderer/TESR items without one (e.g., `translocators:translocator_part:0/:1`) render blank in icons, spotlights, and crafting output slots—describe those recipes on a `"text"` page and point to JEI instead.
- **`$(l:category/entry)` links:** Verify every target path resolves to an existing JSON under `entries/` and is not a `http` URL unless intended.

## 3. Fact-Checking & Pack Parity
- Cross-check every stated number, recipe ingredient, machine gate, cooldown, dimension ID, fluid/gas biome rule, and disabled feature directly against `scripts/**/*.zs`, `config/**/*`, and compiled `.jar`s before writing or approving text.
- Whenever a `.zs` recipe, `user_recipes.xml` override, or `.cfg` toggle changes player-facing behavior, update the corresponding Patchouli entry in the same pass.

## 4. Verification Checks (Run After Every Edit)
Run [check_patchouli.py](./scripts/check_patchouli.py) from the instance root (or `.minecraft`):
```powershell
python "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\patchouli-1-12-2\scripts\check_patchouli.py"
```
