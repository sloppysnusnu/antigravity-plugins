# 1.12.2 Mod Internals, XML & Config Conventions

All mechanics below are verified against compiled 1.12.2 mod JARs (not memory).

## 1. Quick `javap -c` Inspection (PowerShell 5.1)
- List matching classes inside a jar:
  ```powershell
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $z = [System.IO.Compression.ZipFile]::OpenRead("path\to\mod.jar")
  try { $z.Entries | Where-Object { $_.FullName -match 'MyClass' } | ForEach-Object { $_.FullName } } finally { $z.Dispose() }
  ```
- Inspect signatures + annotations (`javap -p -v`) or full bytecode (`javap -c -p`):
  ```powershell
  javap -cp "path\to\mod.jar" -c -p com.example.MyClass
  ```
- Always read a method **from offset `0` through its final `return`/`athrow`** before making behavioral claims.

## 2. Forge Recipe Registration & CraftTweaker Timing
- **`#loader crafttweaker` (default):** `crafttweaker.mc1120.events.CommonEventHandler.registerRecipes` runs on `RegistryEvent.Register<IRecipe>` at **`EventPriority.LOWEST`** (between `preInit` and `init`), loading `["crafttweaker", "recipeEvent"]`.
- **`#loader preinit`:** Runs in `CraftTweaker.onPreInitialization`.
- **Post-init actions:** `CraftTweaker.onPostInit` applies queued `MCRecipeManager`, `MCFurnaceManager`, and `LATE_ACTIONS`.
- **Pre-CT `OreDictionary` snapshots:** Mod handlers at `NORMAL` priority (e.g., Techguns `TGOreClusters.RecipeInit()`, where `COAL` also drops `minecraft:diamond`) snapshot `OreDictionary.getOres(name).get(0)` before CraftTweaker runs at `LOWEST`. Always verify cluster/machine outputs in code or JEI rather than assuming unification rewrites them retroactively.

## 3. EnderIO `user_recipes.xml`
Verified against `EnderIO-1.12.2-5.3.70.jar!/assets/enderio/config/recipes/recipes.xsd`:
- **Override / disable:** Match the exact upstream `<recipe name="...">` string:
  - Disable: `<recipe name="Sagmill: Silicon" disabled="true" />`
  - Override: `<recipe name="Sagmill: ClayBlock" required="true">...</recipe>` (`required` defaults to `true`; use `false` for optional mod targets so a missing mod doesn't fail loading).
- **`ThingsString` syntax** (used on `<input name>`, `<output name>`, `<alias item>`—**not** `<recipe name>`, which is a display ID):
  - Comma-separated list with optional `+` (include) / `-` (exclude) prefixes.
  - Optional `item:`, `block:`, `oredict:` prefixes.
  - **Bare unprefixed** OreDict names are valid (e.g., `<input name="oreDiamond, -railcraft:ore:2"/>`).
  - **UPPERCASE** tokens are aliases (defined via `<alias name="..." item="..."/>`).
- **Pre-CT OreDict resolution:** EnderIO parses built-in XMLs (`sagmill_ores.xml`, `alloying_modded.xml`) and `user_recipes.xml` before CraftTweaker runs OreDict unification. Any multi-mod OreDict output (metals, gems like `gemRuby`/`gemSapphire`/`gemAmethyst`, dusts) resolves to whichever mod registered first alphabetically unless explicitly overridden in `user_recipes.xml`.
- **Explicit IDs & IMC override order:** EnderIO loads Core Recipes -> IMC Recipes (e.g., `metallurgy_enderio_alloys.xml`, which warns edits are ignored unless enabled in `general.cfg`) -> `user_recipes.xml`—all before CraftTweaker OreDict unification. Never use OreDict tags or `aliases.xml` tokens (`dustCoal`, `POWDER_OBSIDIAN`, `POWDER_QUARTZ`) as `<output>` in `user_recipes.xml` for unified materials; always pin explicit `modid:item:meta` IDs, override IMC recipes in `user_recipes.xml`, and check `sagmill_dupe_recipe_patches.xml` for upstream `bonus="none"` flags (e.g., `Sagmill: BlazeRod`).
- **SAG Mill `bonus="none"` vs. NuclearCraft Pressurizer loops:** Built-in `sagmill.xml` / `sagmill_vanilla2modded.xml` recipes lacking `bonus="none"` (e.g., `Sagmill: Coal`, `Coal Block`, `Obsidian`, `Quartz Dust`, `Charcoal`, `Emerald Dust`) multiply dust output with Grinding Balls (or built-in `+10%` chances), creating infinite loops with `NuclearCraft` `PressurizerRecipes` / `ManufactoryRecipes`. Always add `bonus="none"` and remove extra-dust chance lines on compressible dusts.
- **`<spawning>` (Powered Spawner / Soul Vial):** Built-in `spawner.xml` defaults `*` to `1.0x` RF (`disabled="false"`), and `*boss*` only blocks Soul Vial capture for entities with `isNonBoss() == false`—non-boss resource entities (`golems:*`, `twilightforest:quest_ram`, `grimoireofgaia:trader`, `techguns:*`, `grimoireofgaia:*`) remain farmable at `1.0x` unless overridden. `EntityDataRegistry` merges overlapping rules via `Double::max` (cost) and `Boolean::logicalOr` (disabled/soulvial), and `Spawning.readResolve()` invalidates an entire `<spawning>` block if **any** `<entity>` fails `Entity.isValid()`. Verify every entity ID via `javap -p -c` (1.12.2 lowercases `ResourceLocation` paths; `@SubscribeEvent` handlers need `-p`).

## 4. Advanced Rocketry XML & `planetDefs.xml`
- **Machine recipe XMLs** (`config/advRocketry/*.xml`, loaded in `postInit`):
  - `useDefault="false"` clears built-in recipes for that machine before loading XML entries.
  - `LibVulpes` `XMLRecipeLoader` splits `<itemStack>`, `<oreDict>`, and `<fluidStack>` values on `;` if present, **otherwise on space** (e.g., `<itemStack>mod:item;2;0</itemStack>` or `mod:item 2 0`).
  - `asteroidConfig.xml` uses an **attribute** with space-separated meta: `<ore itemStack="libvulpes:ore0 10" chance="5" />`.
  - Default machine XML files contain commented-out `<itemStack>ITEM_NAME;SIZE;META</itemStack>` examples at the top—always strip XML comments or parse the XML DOM.
- **`planetDefs.xml`:**
  - `DimensionManager.createAndLoadDimensions(boolean)` reads `./config/advRocketry/planetDefs.xml` (for new/default config) vs. `<world>/advRocketry/planetDefs.xml` (existing save).
  - Any XML parse exception in `planetDefs.xml` is **fatal**: `DimensionManager` logs `A serious error has occured while loading the planetDefs XML` and calls `FMLCommonHandler.instance().exitJava(-1, false)`.

## 5. `LootBags` (`Lootbags_BagConfig.cfg`) & Loot Hygiene
Verified against `LootBags-1.12.2-2.5.8.5.jar` (`mal.lootbags.Bag.populateBag()`, bytecode `308..459`):
- **Whitelist line format:** `modid:item:meta:min:max:weight` (optional 7th field: gzipped NBT byte list separated by `|`).
- **Duplicate rows silently overwrite:** Although `BagWhitelist` is stored as `ArrayList<LootItem>`, `populateBag()` copies it into a `HashMap<String, LootItem>` keyed by `modid + itemName + meta` (+ `nbt.toString()` if present, + `BagWhitelist.indexOf(item)` **only** when `$PREVENTITEMREPEATS:fixed`, i.e., `getItemRepeats() == 3`).
  - On `none`/`damage`/`item` bags, a duplicate row **silently removes and overwrites** the earlier row (last row wins; earlier weight is lost). Always **merge weights** into the existing row when replacing an item with one already in the same bag.
  - On `fixed` bags, duplicate rows are intentional (each row gets its `indexOf` suffix).
- **Disabled bags:** Set `$ISSECRET:true` and all spawn weights to `0` rather than deleting legacy bag IDs needed for save compatibility.
- **Runtime log checks (reactive):** After a fresh launch, check `logs/debug.log` for `[lootbags]: Whitelisted Content Item ... is NULL` (config-disabled or missing item) and `[lootbags]: Item ... has a weighting of 0`.

## 6. Well Mod (`well.cfg`) & Railcraft 12.0.0 Rock Crusher
- **Well Mod (`Well-Mod-v1.0.1-mc1.12.2.jar`, `git.jbredwards.well.common.config.ConfigHandler`):**
  - Routes entries into two separate maps—`downWellData` (liquids) and `upWellData` (gases)—based on `Fluid.isLighterThanAir()`.
  - Overlapping biome entries in `well.cfg` that pair one liquid with one gas are intended, not duplicates.
- **Railcraft 12.0.0 (`railcraft-12.0.0.jar`):**
  - Neither `railcraft-12.0.0.jar` nor `modtweaker-4.0.17.jar` exposes a CraftTweaker API for Rock Crusher recipes. Closing a Rock Crusher bypass requires setting `B:rock_crusher=false` in `config/railcraft/blocks.cfg` (or removing its crafting recipe).
  - Default Rock Crusher recipes (`ModuleFactory$1`) include `minecraft:diamond_ore`, `minecraft:emerald_ore`, `minecraft:coal_ore`, and Railcraft dark ores (`railcraft:ore:2` dark diamond, `railcraft:ore:3` dark emerald).

## 7. Verified Machine CT Arities & Dupe Traps (1.12.2)
- **`IE Fermenter`:** `addRecipe(IItemStack, ILiquidStack, IIngredient, int)` — **0 fluid inputs**.
- **`IE MetalPress`:** `addRecipe(IItemStack, IIngredient, IItemStack, int, int)` — **1 item input + 1 mold** (use `mods.techguns.MetalPress` for 2-item presses).
- **`IE Arc Furnace` recycling:** `blockMetalDecoration1:*` (`steel_scaffolding` = 3 ingots + 3 rods) is whitelisted for recycling; yielding **`>2` rods per ingot** creates a net-positive ingot dupe.
- **`NC ChemicalReactor`:** `("chemical_reactor", 0, 2, 0, 2)` — **0 item inputs**, 2 fluid in -> 2 fluid out. For `fluid + item -> fluid`, use `mods.nuclearcraft.Enricher`.
- **`NC Electrolyzer`** (spelled with `z`): `addRecipe(in, out1, out2, out3, out4, [time, power, rad])`. Default `water` is **`250 mB -> 500 H2 + 250 O2`** (`1000/500` per 500 mB).
- **`AR Lathe` / `LibVulpes`:** `TileMultiblockMachine.getRecipe` returns the **first** match, so earlier XML recipes shadow later additions unless removed first. `AdvancedRocketry` has no native CT integration (`ChemicalReactor` is XML-only).
- **`Alchemistry` `protein`:** `CompoundRegistry` sets `setAutoDissolverRecipe(false)` (dead-end unless explicitly given a `Dissolver` recipe).
- **TelePastries (`0.3.4`) `refillItem`:** `BlockEndCake.getRefillItem()` passes the config string straight to `Item.REGISTRY.getObject(new ResourceLocation(str))`, and `BlockCakeBase` compares `stack.getItem() == getRefillItem()` (no metadata). `modid:item:meta` returns `null`, and bare shared-meta items (e.g. `aquaculture:loot`) match *every* meta. Always configure a single-meta item.
- **EverlastingAbilities (`1.5.1`) `mobAbilityChance`:** `EverlastingAbilities$3` checks `ifle` before `%`, so `I:general.mobAbilityChance=0` safely disables mob ability spawns without a divide-by-zero.
- **LibVulpes (`0.4.2-88`) JEI omissions:** `libvulpes:productrod:2`, `libvulpes:productrod:9`, and `libvulpes:productingot:0` are omitted from JEI by LibVulpes itself; calling `JEI.hide(...)` on them logs `[jei] Could not find any matching ingredients to remove`.
- **CraftTweaker `for i in 0 .. N`:** strictly exclusive of `N` (verified in `ZenTypeIntRange$IntRangeIterator` bytecode; `0 .. 7` yields `0,1,2,3,4,5,6`).
- **`BlockEvent.HarvestDropsEvent` bypasses & `dropChance` discarders:** `industrialforegoing:ore_processor`, `Exchangers` (`doExchangersSilkTouch=false`), and `rats:rat_upgrade_miner` call `Block.getDrops(...)` directly without firing `ForgeEventFactory.fireBlockHarvesting` (bypassing CraftTweaker `onBlockHarvestDrops` scarcity/unification). Even miners that **do** fire `fireBlockHarvesting` (`industrialforegoing:block_destroyer`, Mekanism `Digital Miner`, RFTools `Builder` Quarry) discard (`pop`) the returned `dropChance` float—roll probability directly inside `onBlockHarvestDrops` and clear `event.drops = [] as crafttweaker.item.WeightedItemStack[];` instead of relying on `event.dropChance`.
- **`Rats` `RatsNuggetRegistry.init()`:** Runs in `postInit` against raw `FurnaceRecipes` before CraftTweaker removals, capturing removed ore-smelting outputs (coal/diamond/emerald) unless `rats:rat_upgrade_ore_doubling` is removed.
- **Spawner relocation gates:** Check both `config/mekanism.cfg` (`B:AllowSpawnerBoxPickup`) and `config/capsule.cfg` (`S:opExcludedBlocks`, which is separate from `S:excludedBlocks` and omits `minecraft:mob_spawner`, `end_portal`, and `end_portal_frame` by default).
- **Config-referenced hidden/removed items:** Whenever removing or JEI-hiding an item (e.g., `translocators:diamond_nugget`), scan `.minecraft/config/` for active config keys referencing it (e.g., `translocators.cfg` `"filter_item"`).
- **`Techguns` `TGMachineRecipes` Grinder overrides:** Read the full bytecode including shared local arrays (`aload 13` = `INGOT_OBSIDIAN_STEEL * 3`) and `ironAndWood(...)` calls before rewriting a gun's Grinder outputs so no original drops are accidentally dropped or swapped.
- **`IndustrialForegoing` `WaterResourcesCollectorTile.work()`:** Hardcodes `LootTableList.GAMEPLAY_FISHING` (`LootTable.func_186462_a`) and skips `25%` of work cycles via two `nextBoolean()` rolls. Expanding its loot without changing manual fishing requires a `@WrapOperation` Mixin.


## Resource Packs & PowerShell 5.1 Image Processing
- **Resourcepack `.zip` rules, `GL_LINEAR` edge bleed & 3D model checks:** See [`mc-1-12-2-resourcepack-3d`](../../mc-1-12-2-resourcepack-3d/SKILL.md).
- **PowerShell 5.1 integer division in pixel loops:** `[int]($idx / $w)` uses .NET **banker's rounding** (rounds up to `y + 1` whenever `x >= w/2`, corrupting 2D BFS/flood-fills diagonally). Always use exact integer division: `[int](($idx - $x) / $w)`.
