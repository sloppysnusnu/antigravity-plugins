# Minecraft 1.12.2 + OptiFine G5 3D Model, Blockstate & Feature Details

Companion reference for [`../SKILL.md`](../SKILL.md). Load when authoring complex 3D JSON models, `forge_marker: 1` blockstates, emissives, CTM/CIT, or LabPBR maps.

## 1. Detailed 3D JSON Model Rules
- **`isOpaqueCube` / X-ray check:** Verify mod block classes with `javap` before using non-full/open-cage models. If a block defaults to `isOpaqueCube() == true` (e.g., Alchemistry `BaseBlock` cores), neighboring blocks cull their touching faces and expose X-ray holes around recessed edges. Distinguish open-cage models (true X-ray holes) from Nautilus3D-style closed-perimeter recessed frames (12 outer `0..16` posts/beams + sealed recessed panels, 0 through-holes).
- **Sub-face UV math on split frames:**
  - When splitting a rotated cube face (e.g., `up: {rotation: 180}`) into a 9-piece recessed frame, transform each sub-UV to `[16-u2, 16-v2, 16-u1, 16-v1]` alongside `"rotation": 180` so pieces don't flip in place.
  - On East/West recessed horizontal inner bevels (`BeamBot{W,E}:up`, `BeamTop{W,E}:down`) that span Z (`12px`) × X (`2px`), add `"rotation": 90` (or transpose UVs) to avoid 36×–51× UV stretching.
- **Config & custom loader check:** Verify enabled worldgen ores in `.minecraft/config/` before adding 3D models for disabled ores, and check `models/block/` directly when a mod uses custom blockstate loaders (e.g., Betweenlands `internal/winter_event`).
- **Auto-UV hazard & aspect-matched UVs:** When omitting `"uv"` on thin elements (`min(w, h) <= 2.0`), MC slices arbitrary sub-rectangles — textures used on narrow auto-UV strips (e.g., `brass_trim`, `dark_steel`) **must** be truly seamless with no interior rivets or border grooves. Match `"uv"` spans proportionally to element dimensions (e.g., `[0, 3.5, 16, 12.5]` on a `2:1` display) instead of mapping `[0, 0, 16, 16]` onto non-square faces.
- **Multipart plug/prong alignment:** When a 3D multipart prong plugs into a painted socket face (`uv: [0,0,16,16]`), verify `(prong_coord - socket_min) / socket_span * 16` aligns to the socket PNG's pin-hole pixel bounds.
- **Display transforms:** Inherit `"parent": "minecraft:block/block"` so standard inventory/handheld transforms work without boilerplate.

## 2. Forge `forge_marker: 1` Blockstates & OptiFine G5 Quirks
- **`defaults.textures` overrides model `textures`:** In Forge 1.12.2 `forge_marker: 1` blockstates, a mod JAR's `defaults.textures.front` silently **overrides** a resource pack model's own `"textures": { "front": "..." }` on default/off/inventory states. Whenever a mod swaps a `#front` texture via blockstate states (`off`/`standby`/`on`), **override the blockstate JSON itself** (and give each machine its own matching-trim standby/active PNGs).
- **Reshaping one variant of a multi-axis `forge_marker: 1` blockstate:** Shrinking/reshaping a single `type` variant when another axis attaches shared `submodel`s (e.g., Refined Storage `portable_grid` `disk_state`) leaves the shared `submodel` floating at `16×16` coordinates, while converting to vanilla `multipart` drops `forge_marker: 1` `defaults.textures` for sibling variants. Keep overrides dimension-compatible with shared sub-models, or move radically reshaped variants into a standalone addon block.
- **OptiFine G5 compatibility:**
  - Avoid deeply nested `forge_marker: 1` sub-models; prefer flat model references so G5's mesh cache doesn't drop variants.
  - Set Smooth Lighting to *Off* or *Maximum* (not intermediate) when debugging shading artifacts on custom models.
  - When `uvlock: true` conflicts with random block rotation, toggle **Video Settings → Quality → Alternate Blocks**.

## 3. Texture Craft, Animations & Alpha Hygiene
- **Solid vs translucent layers:** Only use `alpha < 255` on blocks whose Java class returns `CUTOUT`/`TRANSLUCENT` from `getBlockLayer()`. On `SOLID` blocks, keep textures **100% opaque (`A=255`)** or transparent pixels render black.
- **Animations (`.png.mcmeta`):** Vertical strip only (`width × (frame_h * N)`). Default frames are square (`h % w == 0`); explicit `"width"` / `"height"` override frame size. Companion `<name>.png.mcmeta`: `{"animation": {"frametime": 4, "interpolate": false}}` (`20 ticks = 1 s`).
- **32×32 craft & indoor values:** Downscale high-res art via a step-down mipmap chain (halving until `64×64`, then bicubic to `32×32`). Avoid near-black casings (`avg lum < 25` collapses into an unreadable blob indoors; keep dark gunmetal around `lum 55–85` with `110–140` bevel highlights). On small screen emblems (`∞`), keep inner loop centers hollow/dark and bezel shading symmetric.
- **Alpha edge bleed (`GL_LINEAR`):** On transparent PNGs (GUIs/cutouts), zero RGB on `alpha == 0` pixels and bleed opaque neighbor RGB 1px outward to prevent white bilinear halos.

## 4. OptiFine 1.12.2 HD U G5 Feature Paths (Verified in `OptiFine_1.12.2_HD_U_G5.jar`)
1.12.2 G5 splits paths between `optifine/` and `mcpatcher/` — **do NOT use 1.13+ `optifine/ctm/` or `optifine/cit/`** (silently ignored in G5):
- **Emissive textures (`net.optifine.EmissiveTextures`):**
  - Config: **only** `assets/minecraft/optifine/emissive.properties` (`suffix.emissive=_e`). Works across modded namespaces (`assets/<modid>/textures/.../<name>_e.png`).
  - `SOLID` base textures render their emissive overlay in **`CUTOUT_MIPPED`** — use strict binary alpha (`0` or `255`) and log per-file lit-pixel `%` (fail fast on `0%` monochrome leaks or unintended `>50%` casing/stone glow).
  - Copy matching `.png.mcmeta` as `_e.png.mcmeta` for animated bases (strip trailing commas and Chisel `"ctm"` blocks; delete non-animated CTM-only `.mcmeta`s).
  - Never attach `_e.png` to a shared texture reused by another block (e.g., `ingot_block/uranium` reused as an ore `#nugget`) — copy to a dedicated texture first.
  - Keep every opaque (`A > 0`) pixel in `<name>_e.png` identical in RGB to its base `<name>.png` (`0` RGB diffs). On animated strips, verify row `0` and row `H-1` tile seamlessly and use `"interpolate": false` for crisp pixel-art displays.
- **Connected Textures (`net.optifine.ConnectedTextures`):** **only** `assets/minecraft/mcpatcher/ctm/<group>/<name>.properties`. Methods: `method=ctm` (`47` tiles) or `method=ctm_compact` (`5` tiles). `connect` values in G5: **`block`**, **`tile`**, or **`material`** (no `state` in 1.12.2 G5).
- **Custom Item Textures (`net.optifine.CustomItems`):** **only** `assets/minecraft/mcpatcher/cit/` (`mcpatcher/cit.properties`).
- **Random Entities (`net.optifine.RandomEntities`):** supports **both** `assets/minecraft/optifine/random/` and legacy `assets/minecraft/mcpatcher/mob/`.
- **LabPBR shader maps (shader packs only):**
  - `<name>_n.png`: R=X, G=Y (DirectX `Y-` top-down), B=AO, A=height/POM.
  - `<name>_s.png`: R=smoothness, G=F0/metalness (`0–229` dielectrics, **`230–255`** metals), B=porosity/SSS, A=emission (**`255` = disabled**, `0–254` = active emission).
