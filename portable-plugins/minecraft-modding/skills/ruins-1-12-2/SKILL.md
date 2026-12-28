---
name: ruins-1-12-2
description: >-
  Use when editing or auditing Minecraft 1.12.2 AtomicStryker's Ruins
  .minecraft/config/ruins.txt or ruins_config/**/*.tml templates, spawners, or
  dim logs, including during broad modpack audits.
---

# 1.12.2 Ruins (.tml & ruins.txt) Rules

## 1. File & Header Invariants
- **Encoding**: Save `.tml` files as UTF-8 **without BOM** (BOM breaks line-1 header parsing).
- **Biome registration & per-world shadowing (`ruins.txt`)**: Every populated biome folder in `.minecraft/config/ruins_config/` must have a case-sensitive `specific_<biome>=<value>` entry in `ruins.txt` (missing entries default to `0.0` and fall back to `generic/` 100% of the time). `FileHandler` copies `config/ruins.txt` into `<save>/ruins.txt` **once** when absent—editing `config/ruins.txt` does not affect existing worlds. Do not put spaces around `allowedDimensions=` values (Ruins does not `.trim()` them).
- **Dimension isolation**: Set `dimensionsToSpawnIn=overworld` on `generic/` templates if custom dimensions are in `allowedDimensions`, so `generic/` fallbacks do not leak into other dimensions.
- **Non-vanilla surfaces**: Prefix **every** comma-separated block with its mod ID in `acceptable_target_blocks=` (e.g., `thebetweenlands:swamp_grass,thebetweenlands:mud,thebetweenlands:peat,thebetweenlands:silt,thebetweenlands:betweenstone`); `RuinTemplate` calls `new ResourceLocation(token)` per token, so unprefixed entries resolve to `minecraft:*` and are silently dropped.
- **`teblocks=`**: Only used by `/parseruin` export (`World2TemplateParser`), not worldgen; keep it limited to actual TileEntities used in templates.
- **`dimensions=` order**: `dimensions=height,rows,cols` (`rows` = lines per `layer`, `cols` = comma-separated entries per line); swapping `rows` and `cols` causes `NoSuchElementException` in `RuinTemplateLayer`.

## 2. Rule & Block Safety
- **Sequential `ruleN=` indexing:** Verified in `RuinTemplate.java`: Ruins ignores the number `N` in `ruleN=`. When the first rule is **named** (e.g., `rule1=...` or `rule=...`), Ruins auto-creates default rule `#0` (`0,100,?air`) and assigns named rules **`1..k`** sequentially; only a **nameless `=...`** line before all other rules gets `#0`. Missing or duplicate rule lines shift indices and cause `IndexOutOfBoundsException` or dead rules. Also avoid spaces inside layer cells (`RuinTemplateLayer.java:23` calls `Integer.parseInt` without `.trim()`).
- **Special rules**: Never prefix `preserveBlock`, `MobSpawner:`, or `IInventory;` with `minecraft:`.
- **Safe block replacements**: Anchor regexes (`(?<![a-z0-9_:])`) so partial matches do not corrupt `mossy_cobblestone` or `double_stone_slab`.
- **Jar-verified IDs**: Verify modded block IDs, blockstates, and entity `ResourceLocation`s in `.jar` files (`twilightforest:maze_stone`, not `mazestone`; avoid non-standard slice blocks like `engineersdecor:halfslab_rebar_concrete` in `.tml` rules).
- **Visual consistency**: Keep fences and trim within one connecting family (e.g., `immersiveposts:fence_iron-0` rather than mixing `immersiveengineering:metal_decoration1-0` and `fence_iron-0`, and avoid brick blocks on metal antennas/turbines).
- **Button/switch orientation (`rsgauges`)**: Vanilla `BlockButton`/`BlockLever` metadata (`1=E, 2=W, 3=S, 4=N, 5=Up, 0=Down`) does **not** match `rsgauges` `EnumFacing` (`0=Down, 1=Up, 2=N, 3=S, 4=W, 5=E`). Always remap `1->5, 2->4, 3->3, 4->2, 5/6->1, 0/7->0` (ceiling/floor `0`/`1` require `WALLMOUNT` switches like `pulseswitch1`/`bistableswitch1`; preserve `+8` powered bit only on `bistableswitch1`) and verify attachment against `.tml` layer neighbors.
- **Single-family doors & trapdoors**: Keep one consistent door/trapdoor family per structure (`engineersdoors` on Overworld, `enderio:block_dark_steel_*` on AR planets, `thebetweenlands:rotten_plank_*` in Betweenlands, `minecraft:dark_oak_door`/`trapdoor` in Twilight Forest).
- **Check `mcmod.info` for modid**: Never infer a modid from its `.jar` filename (`engineers_doors-*.jar` has modid `engineersdoors`, not `engineers_doors`).
- **Include `templateparser/` for `adjoining_template`**: `adjoining_template=` resolves relative to `config/ruins_config/` and often spawns `templateparser/*.tml` (e.g., `PowerLine.tml` -> `templateparser/PowerLine1..3.tml`); include them in bulk block/fence passes.
- **Ceiling support for thin inset blocks**: Thin ceiling-mounted blocks with a `1x1x1` hitbox (`engineersdecor:iron_inset_light-0`) must have a full solid block at `Y+1`—never `0` (air) or a bottom-half `stone_slab-0`.
- **1.12.2 vanilla IDs (`.schem` conversions)**: Use `minecraft:stone_stairs` (not `cobblestone_stairs`), `minecraft:wooden_door` (not `oak_door`), ladder meta `N=2,S=3,W=4,E=5`, and door meta lower `E=0,S=1,W=2,N=3` (`+4` open) / upper `8 + (hinge==right ? 1 : 0)`.

## 3. Verification (PowerShell & Logs)
- Run [check_ruins.ps1](./scripts/check_ruins.ps1) from the instance root to validate UTF-8 BOM, banned tokens, `dimensions=height,rows,cols`, sequential `rule1..k` indexing, layer cell bounds, `specific_<biome>=` registration, and active `ruins_log_dim_*.txt` errors (entire log files for dimensions outside `allowedDimensions` are skipped; pass `-Strict` to fail on warnings):
  ```powershell
  powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\ruins-1-12-2\scripts\check_ruins.ps1"
  ```
- `/testruin <Name> ~ ~ ~ 0` prepends `templateparser/` only when `<Name>` contains no `/`; any relative `subdir/Name` under `.minecraft/config/ruins_config/` works (the file must be writable).
