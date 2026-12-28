---
name: alchemistry-dissolver-design
description: >-
  Use when adding, editing, or auditing Minecraft 1.12.2 Alchemistry Dissolver,
  Combiner, Fission, or Fusion CraftTweaker recipes (ores, alloys, gems, stones)
  or tracing how any Alchemistry element is obtained.
---

# Alchemistry Dissolver Recipe Design Rules

## 1. Probability & Override Invariants
Signature (verified in `al132.alchemistry.compat.ct.CTChemicalDissolver`): `Dissolver.addRecipe(input, relativeProbability, rolls, outputs)`.
- **`relativeProbability == true` (weighted choice):** `ProbabilitySet.calculateOutput()` normalizes each row by `prob / total` (all-zero `total == 0` yields `NaN` -> 0 drops; mixed-sign `total == 0` yields `+Infinity` -> always drops row 0; `total < 0` inverts terms). As a **pack design convention**, keep every weight `> 0` and sum to exactly `100` so numbers read directly as percentages.
- **`relativeProbability == false` (independent rolls):** Each row is rolled independently via `prob >= Random.nextInt(101)` (`0..100` inclusive), which truncates fractional weights to `(floor(p) + 1) / 101` (e.g. `0.5` drops `1/101`). Rows do **not** need to sum to `100` (`p <= 100`). **Gotcha:** `p == 0` still triggers `1/101` (~0.99%) of the time (flagged as `WARN`); only `p < 0` guarantees 0% drop.
- **Runtime constraints (`alchemistry-1.0.37`):** `rolls <= 0` yields 0 drops (`IntRange(1, rolls)`); `row[0]` only accepts `Double` or `Integer` (`Float`/`Long`/`null` throw `ClassCastException`/`TypeCastException`); `input` must be `IOreDictEntry` or `IItemStack` (compound ingredients like `<a> | <b>` are silently ignored).
- Call `Dissolver.removeRecipe(<item>)` before adding a custom recipe for any ore, ingot, dust, or block that has an auto-generated Alchemistry Dissolver recipe.
- **`Combiner` / `Dissolver` pairs:** When pairing `Combiner.addRecipe` with a guaranteed `Dissolver.addRecipe(..., false, 1, [[100, ...]])`, make gem/material pairs dissolve **at a loss** (~75% of bulk elements, keeping trace elements at 1; ask before choosing the loss) so players cannot cycle them for free. Reserve plain 1:1 pairs for unified metal ingots.
- **Gem-via-Combiner scarcity:** If a pack restricts whole gems, synthesize shards (9 shards = 1 gem) at a net-loss element ratio rather than whole gems.
- **Default Combiner recipes (`ModRecipes.initCombinerRecipes`):** Alchemistry registers coal/charcoal (8 carbon each) and diamond (512 carbon, 8 of 9 slots), with no emerald recipe. Check these against coal/gem scarcity gates and remove with `Combiner.removeRecipe`.
- **OreDict unification timing (`CommonProxy.init()`):** `alchemistry` calls `ModRecipes.initOredict()` in `FMLInitializationEvent`, which can run **after** `crafttweaker`'s `FMLInitializationEvent`. `for st in ore.items` loops (`unifyOre`) will not see `alchemistry:ingot:*` yet. Call `<ore:ingotX>.remove(<alchemistry:ingot:N>)` **explicitly** instead—CraftTweaker records it in `MCOreDictEntry.REMOVED_CONTENTS` and `CommonEventHandler.onOreDictEvent` strips it retroactively when Alchemistry fires `OreRegisterEvent`.

### Element Acquisition Audits (Never Report a "Sole Route" from `.zs` Alone)
Before claiming an element has only one source, check all 4 layers:
1. **CraftTweaker scripts** (`.zs`): `Dissolver`/`Combiner`/`Atomizer`/`Liquifier`/`Evaporator`/`Electrolyzer` add/remove calls, plus dynamic `mods.alchemistry.Util.get(...)` loops and `mods.alchemistry.Util.createElement(...)` (no `Z <= 118` cap).
2. **`config/alchemistry/*.xml`**: Alchemistry parses every `.xml` file in that folder (not just `custom.xml`) for `dissolver`, `combiner`, `atomizer`, `liquifier`, `evaporator`, and `electrolyzer`.
3. **JAR defaults (`alchemistry-*.jar`)**: Check `ModRecipes.class` (built-in recipes that `.zs` may remove — cross-check `crafttweaker.log` for `Removed Chemical Dissolver Recipe`) and `CompoundRegistry.class` (indirect compound outputs).
4. **Multiblocks:**
   - **Fusion (`TileFusionController`, no static recipe list or JEI category):** Computes `ElementRegistry.get(Z1 + Z2)` at runtime from two `ItemElement` inputs (by metadata). Any pair summing to `Z_out` produces it (including custom elements `Z > 118`). Check `config/alchemistry.cfg` `[fusion]` (`fusionEnergyCapacity >= fusionEnergyperTick`; cost per craft is `(fusionProcessingTicks + 1) × fusionEnergyperTick` due to extraction on the completion tick) and recipe gating on `fusion_controller`, `fusion_core`, and `fusion_casing`.
   - **Fission (`ModRecipes.initFissionRecipes`):** Runs once in `postInit`; splits `Z > 1` into `ceil(Z/2)` + `floor(Z/2)` (`0` when even). With built-in `1..118` (`oganesson`), Fission reaches at most `Z = 59` (`praseodymium`) and cannot produce `Z >= 60`.

## 2. Stone-Based Ores & Stones
- Include `silicon` (or `silicon_dioxide`) alongside the primary metal(s) to reflect host rock (e.g., `55%` primary metal, `20%` `silicon`, `15%` secondary, `10%` trace elements).
- Include 2–3 minor/trace elements (2–10% each) rather than a flat 2-way split.
- When auditing ore Dissolver recipes, check **all active worldgen ores** (not only existing `Dissolver.addRecipe` entries in `.zs` scripts) for 1-element Alchemistry defaults.
- Cap common/light elements (`oxygen`, `carbon`, `hydrogen`) to modest amounts (`4–16` per ore, never `64–96`).

## 3. Alloys, Nether & End Metals
- **Avoid redundancy:** Across a metal family, do not reuse the same 2–3 base elements or identical `[50, 30, 20]` splits.
- **Vary probability shapes:** Mix 3-way and 4-way splits (e.g., `[55, 25, 15, 5]`, `[45, 35, 20]`, `[65, 30, 5]`, `[45, 30, 22, 3]`).
- **Differentiate by tier/lore:**
  - **Overworld / Alloys:** Use distinct transition/refractory metals (`vanadium`, `chromium`, `molybdenum`, `zirconium`, `rhodium`, `iridium`, `niobium`, `indium`, `gallium`, `lanthanum`, `scandium`).
  - **Nether:** Lean into `sulfur`, `phosphorus`, `selenium`, `arsenic`, `antimony`, `bismuth`, `strontium`, `magnesium`, `yttrium`.
  - **End:** Use high-tier/exotic elements (`tungsten`, `osmium`, `rhenium`, `tantalum`, `tellurium`, `lutetium`) with optional `2–5%` trace `xenon`.

## 4. Verification (PowerShell)
- Run [check_dissolver_probs.ps1](./scripts/check_dissolver_probs.ps1) from the instance root to verify `Dissolver.addRecipe` arity (4 args), `rolls > 0`, sum `== 100` for `relativeProbability=true`, and `<= 100` for `relativeProbability=false` (supports `-Strict`):
  ```powershell
  powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\alchemistry-dissolver-design\scripts\check_dissolver_probs.ps1"
  ```
