---
name: modpack-1-7-10
description: >-
  Use when auditing, debugging, or editing Minecraft 1.7.10 Forge/FML modpacks
  (ID conflicts, coremod/ASM crashes, MineTweaker3/NEI scripts, EnderIO/CoFH/
  Reika's mods, or FastCraft/OptiFine vs Angelica/ArchaicFix/LWJGL3ify stacks).
---

# 1.7.10 Modpack Hygiene & Audit Rules

Run commands from the instance root containing `.minecraft\`.
- **Mod internals, ID caps, crash signatures & configs:** [1-7-10-mod-mechanics.md](./references/1-7-10-mod-mechanics.md).
- **Static & log validator:** [verify_modpack_1_7_10.ps1](./scripts/verify_modpack_1_7_10.ps1).

## 1. Verify Against Disk, Never Memory
- 1.7.10 has **no** JSON crafting recipes (`assets/**/recipes/*.json`), **no** JSON loot tables (`loot_tables/*.json`), and **no** `META-INF/fml_cache_annotation.json`; many JARs also omit `mcmod.info`.
- Inspect active JARs in `mods/` and `mods/1.7.10/` (ignoring `.jar.disabled`) via `javap -c` — always read a method from offset `0` through its final `return`/`athrow` before citing behavior.
- Mod IDs **and** item names are case-sensitive in 1.7.10 registries and MineTweaker3 brackets (`<IC2:itemPartCircuitAdv>`, `<AWWayofTime:bloodLight>`).
- Check `scripts/`, `modpack/common/scripts/`, `modpack/<mode>/scripts/` (FTB Tweaks), and `<world>/scripts/` before adding edits.

## 2. Numeric IDs & Save Safety
- Respect 1.7.10 hard caps: Blocks `0..4095`, Items `4096..31999`, Biomes `0..255` (`0..127` for mutation-offset mods like Erebus), Potions `0..31` vanilla, Enchantments `0..255`, DataWatcher `0..31` per entity, unique Dimension IDs.
- Dump active IDs (NEI Data Dumps, EnderIO `<dumpRegistry>`, or `AntiIDConflict`) before reassigning IDs; never remap IDs or toggle `NotEnoughIDs`/`EndlessIDs` on an existing save without a backup (`level.dat` `FML.ItemData` corruption risk).
- Audit `config/forge.cfg` for `B:removeErroringEntities` / `B:removeErroringTileEntities` (silently deletes ticking entities/TEs instead of crashing) and keep client-only mods off dedicated servers.

## 3. Scripting, Bypass & Config Hygiene
- MineTweaker3 executes `.zs` scripts in `FMLServerAboutToStartEvent` (world load or `/mt reload`), **not** at main menu; ModTweaker2 removals often need a full restart.
- Never use 1.12.2 syntax: `recipes.addShaped`/`addShapeless` take **no recipe-name string**; hide items with `mods.nei.NEI.hide(...)` (not `JEI.hide`).
- When removing/gating an item or stripping `<ore:...>` tags, audit OreDict consumers, alternate machine bypasses (furnace, SAG Mill, Pulverizer, IC2, RotaryCraft), and config-disabled `NEI.hide(...)` calls.
- Unify ore worldgen in `config/cofh/world/*.json` + mod configs; pin pre-MT machine outputs in `config/enderio/OreDictionaryPreferences_User.xml` and `config/aobd.cfg`.
- Version-lock Reika mods by numeric major (`V21*`), never edit signed Reika JARs, and keep `*_PackModifications.cfg` to `Description` or `Description:Reason` (max 1 colon).
- Never mix legacy render/ASM optimizers (`OptiFine`, `FastCraft`, `BetterFPS`) with the modern GTNH stack (`Angelica`, `ArchaicFix`, `LWJGL3ify`).
- Leave no temp/scratch files inside `.minecraft/`; store multi-subsystem full-pack audit trackers (`mod_classification.md`, `audit_findings.md`) in the instance root outside `.minecraft/`.

## 4. Verification Workflow
- **Stale-log guard:** Check timestamps on `minetweaker.log`, `logs/fml-client-latest.log` (or `fml-server-latest.log`), and `logs/latest.log` against `mods/`, `scripts/`, `modpack/`, and `config/` — check both FML and `latest.log` (launchers can update one without the other). Downgrade stale `minetweaker.log` errors to warnings during offline edits.
- Run the validator from the instance root (or pass `-InstanceRoot`; add `-Strict` to fail on warnings):
  ```powershell
  powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\modpack-1-7-10\scripts\verify_modpack_1_7_10.ps1"
  ```

## 5. Common 1.7.10 Mistakes
| Mistake | Fix |
| --- | --- |
| Checking `crafttweaker.log` or `logs/debug.log` | Check `minetweaker.log`, `logs/fml-client-latest.log`, and `logs/latest.log` |
| Editing `config/enderio/*_Core.xml` or `_Core.json` | Edit `*_User.xml` / `*_User.json` (`_Core` is overwritten) |
| Using `JEI.hide(...)` or named `recipes.addShaped("id", ...)` | Use `mods.nei.NEI.hide(...)` and unnamed `recipes.addShaped(out, grid)` |
| Trusting main-menu `minetweaker.log` (`Sucessfully built item registry`) | Load a world or run `/mt reload` to execute `.zs` |
| Assuming `DragonAPI.cfg` holds IDs or Reika uses `I:` IDs | Check mod configs like `ChromatiCraft.cfg` (`S:` string-prefixed IDs) |
| Mixing `Angelica`/`LWJGL3ify` with `OptiFine`/`FastCraft`/`BetterFPS` | Pick either the legacy Java 8 stack or the modern GTNH stack |
