---
name: modpack-1-12-2
description: >-
  Use when auditing or editing Minecraft 1.12.2 modpacks across recipes,
  configs, unification, loot tables, or progression (pair with patchouli-1-12-2,
  ruins-1-12-2, alchemistry-dissolver-design, crafttweaker.md, or moddev-1-12-2).
---

# 1.12.2 Modpack Hygiene & Audit Rules

Follow these rules when editing or auditing Minecraft 1.12.2 modpack instances (run commands from the instance root containing `.minecraft\`).
- **Mod internals & XML/config conventions** (`javap -c` PS 5.1 patterns, Forge recipe-registration priority, EnderIO `user_recipes.xml`, Advanced Rocketry XML/`planetDefs.xml`, `LootBags` overwrite rules, Well Mod, Railcraft 12.0.0, machine CT arities): see [1-12-2-mod-mechanics.md](./references/1-12-2-mod-mechanics.md).
- **Full-pack & multi-subsystem audits** (persistent `<instance>\mod_classification.md`, `audit_findings.md`, and `loot_tables_and_overrides.md`, load-order collisions, native machine bypasses, Mixin JAR inspection): see [full-pack-audit.md](./references/full-pack-audit.md).

## 1. Verify Against Disk, Never Memory
- When a user names a machine or item without a mod ID, search `.minecraft/config/` and mod lang files for all matches and ask before editing if ambiguous.
- Search `.minecraft/scripts/**/*.zs` before adding a recipe removal, `JEI.hide`, or OreDict edit to confirm it is not already handled.
- Inspect `.minecraft/mods/*.jar` (lang files, `assets/**/recipes/*.json`, or `javap -c`—read full enclosing methods per [1-12-2-mod-mechanics.md](./references/1-12-2-mod-mechanics.md)) and `.minecraft/config/` before citing any registry ID, numeric metadata, OreDict tag, fluid/gas unit math, or mod machine behavior. Never guess metadata from `blockstates/*.json` variant counts.
- For large instances, triage with PowerShell indexing/cross-reference scripts before blindly reading multi-thousand-line configs or all `.jar` files.

## 2. Bypass, Side-Effect & Unification Checks
- **Alternate routes:** When removing or gating a crafting recipe, audit furnaces, crushers, alloyers, Metal Press, Lathe, Alchemistry machines (`Dissolver`/`Combiner`/`Atomizer`/`Liquifier`/`Evaporator`/`Electrolyzer`/`Fission`/`Fusion`, including runtime-computed paths with no static recipe list or JEI category), Precision Assembler schemes, Brewing Stands, and OreDict fallbacks.
- **Unifying ingots/dusts:** Also remove/redirect pre-registered machine recipes (Alchemistry `Combiner`/`Dissolver`, NuclearCraft `Manufactory`, Mekanism `crystallizer`, `advRocketry/Crystallizer.xml`) and disable duplicate ore worldgen in `.minecraft/config/`.
- **Removing/updating a mod `.jar`:**
  - Search `.minecraft/config/`, `.minecraft/scripts/`, `.minecraft/patchouli_books/`, and loot/structure configs for dangling `<modid:*>` or `<liquid:*>` IDs and orphaned configs/guidebook entries.
  - Check remaining `.minecraft/mods/*.jar` (`mcmod.info` dependencies and Mixin target JSONs) for orphaned addon/patch jars whose parent mod is gone.
- **Disabling a block/item in `.minecraft/config/`:**
  - Search all `.zs` scripts and configs (including `ruins_config/**/*.tml`, loot configs, and XMLs) for references to the disabled ID.
  - Inspect mod code for hidden fallback recipes or broken downstream recipes triggered when that block is off.
  - Remove or guard `JEI.hide(...)` calls for config-disabled items (otherwise JEI logs `Could not find any matching ingredients to remove`), hide lingering JEI categories (`JEI.hideCategory`), and remove stale tooltips.
  - When guarding `JEI.hide(...)` with metadata conditions, match **only** the exact disabled metas verified in the jar/config—never a wider contiguous range that sweeps in unconditionally registered items.
- **OreDict consumers after `.remove(...)`:** Scan `.minecraft/scripts/**/*.zs`, `config/advRocketry/*.xml`, and `config/enderio/recipes/user/*.xml` (both `oredict:tag` and bare `tag`) to confirm no active recipe relies on an emptied OreDict entry.
- Keep OreDict stripping safe for decorative variants (e.g., Chisel blocks) and partially disabled mods.
- **Loot, structures & starter gear:** Audit for progression skips, stale numeric IDs, or hidden/removed items across loot/dungeon/structure configs (e.g., `Lootbags_BagConfig.cfg`, `DLDungeonsJBG/`, `ruins_config/**/*.tml`, `treasure2/`, starter-gear configs) and mod JAR `loot_tables/*.json`.
- **Pre-CT `OreDictionary` snapshots & yield-multiplier dupe traps:** Verify pre-CT machine/cluster snapshots and conservation loops (`IE Arc Furnace`, `NC Melter`, `Alchemistry Dissolver`, `EnderIO SAG Mill` ↔ `NC Pressurizer`) per [1-12-2-mod-mechanics.md](./references/1-12-2-mod-mechanics.md).

## 3. Config, Docs & Export Hygiene
- Keep `.minecraft/patchouli_books/`, tooltips, and JEI info entries aligned with actual recipes, gates, and config numbers.
- Leave no temporary scripts, scratch backups, or test artifacts inside `.minecraft/` unless listed in the instance-root `.packignore`.
- Preserve exact Forge `.cfg` `# Configuration file` structure, `B:`/`I:`/`S:`/`D:` type prefixes, and quoted special-character strings.

## 4. Verification Workflow
- Re-read the diff and search `.minecraft/scripts/` for any removed `import` alias, helper, item ID, or recipe category to confirm zero dangling matches remain.
- **Stale-log guard:** Compare `.minecraft/crafttweaker.log` `LastWriteTime` (or `logs/debug.log` **launch time** if `crafttweaker.log` is absent—never `debug.log` shutdown `LastWriteTime`, and avoid pre-init timestamps that flag Forge's own startup config flushes) against `.minecraft/mods/`, `.minecraft/scripts/`, `.minecraft/config/`, and `.minecraft/patchouli_books/`. If any non-runtime file is newer, treat logs as `[STALE LOG]` and run static checks until a live launch refreshes them (`verify_modpack.ps1` downgrades stale `crafttweaker.log` errors to warnings so offline fixes can still be statically verified).
- **Forge 1.12.2 log prefixes:** Search `debug.log` with `/ERROR\]|\[ERROR\]` (never `\[ERROR\]` alone, which skips `[Thread/ERROR] [mod]:` lines). FML state codes: `U`=Unloaded, `L`=Loaded, `C`=Constructed, `H`=Pre-init, `I`=Init, `J`=Post-init, `A`=Available, `D`=Disabled, `E`=Errored (e.g., `LCHIJA`/`UCHIJA` = fully loaded).
- **Silent no-op removals:** Check whether `.remove(...)` calls silently matched zero recipes or missed native `.jar` recipe JSONs/classes.
- **Reactive vs. static limit:** `verify_modpack.ps1` statically checks **mod IDs** (not per-item `.cfg` toggles). Log checks for `[lootbags]:.*is NULL` and `[jei]:.*Could not find...` are reactive (require a fresh launch; counted as warnings when logs are fresh).
- Run [verify_modpack.ps1](./scripts/verify_modpack.ps1) from the instance root (or pass `-InstanceRoot`; add `-Strict` to fail on warnings):
  ```powershell
  powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\modpack-1-12-2\scripts\verify_modpack.ps1"
  ```

## 4.5 Full-Pack & Multi-Subsystem Audits
Always start by checking/creating `<instance>\mod_classification.md`, `<instance>\audit_findings.md`, and `<instance>\loot_tables_and_overrides.md` (outside `.minecraft/`), and follow the full audit checklist in [full-pack-audit.md](./references/full-pack-audit.md).

## 5. Related Skills & Rules
- [`alchemistry-dissolver-design`](../alchemistry-dissolver-design/SKILL.md): Balance invariants, `relativeProbability` semantics, and verification for `Dissolver.addRecipe`.
- [`mc-1-12-2-resourcepack-3d`](../mc-1-12-2-resourcepack-3d/SKILL.md): Minecraft 1.12.2 + OptiFine G5 resource pack, 3D JSON model, CTM/CIT/emissive, and validator rules.
- [`moddev-1-12-2`](../moddev-1-12-2/SKILL.md): Developing Minecraft 1.12.2 Java mods with RetroFuturaGradle and `CleanroomMC/ForgeDevEnv`.
- [`patchouli-1-12-2`](../patchouli-1-12-2/SKILL.md): Patchouli guidebook formatting, recipe/link validation, and fact-checking.
- [`ruins-1-12-2`](../ruins-1-12-2/SKILL.md): AtomicStryker's Ruins `.tml` / `ruins.txt` invariants and log checks.
- **Rule** `crafttweaker.md` (`~/.gemini/config/rules/crafttweaker.md`): CraftTweaker 1.12.2 ZenScript invariants (`javap` signatures, `List` `[]` crash, closure `static` reassignment, `brewing.removeRecipe`, `<liquid:...>` ghost fallback).

