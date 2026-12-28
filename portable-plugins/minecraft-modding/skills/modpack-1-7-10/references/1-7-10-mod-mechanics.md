# 1.7.10 Mod Internals, Configs & Crash Signatures

Mechanics below are verified against installed 1.7.10 JARs/configs unless noted as upstream compatibility docs.

## 1. `javap -c` & 1.7.10 JAR Inspection (PowerShell 5.1)
- List matching classes inside a JAR:
  ```powershell
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $z = [System.IO.Compression.ZipFile]::OpenRead("path\to\mod.jar")
  try { $z.Entries | Where-Object { $_.FullName -match 'MyClass' } | ForEach-Object { $_.FullName } } finally { $z.Dispose() }
  ```
- Inspect signatures or bytecode:
  ```powershell
  javap -cp "path\to\mod.jar" -c -p com.example.MyClass
  ```
- Always read a method **from offset `0` through its final `return`/`athrow`** before making behavioral claims.
- 1.7.10 JARs do **not** contain `META-INF/fml_cache_annotation.json`, `assets/**/recipes/*.json`, or `loot_tables/*.json`. Many JARs also omit `mcmod.info`, so cross-check mod IDs against a fresh FML `UCHI*` table when available.

## 2. Numeric ID Limits, Crash Signatures & Dumps
| ID Space | Vanilla/Forge Limit | Common Crash / Symptom |
| --- | --- | --- |
| Block IDs | `0..4095` | `IDConflictException` / world corruption |
| Item IDs | `4096..31999` (32,000 cap) | `ArrayIndexOutOfBoundsException` / ID exhaustion |
| Biome IDs | `0..255` (`0..127` for mutation-offset mods like Erebus) | `Reika.DragonAPI.Exception.IDConflictException: CONFLICT: Biome IDs`; `Erebus biome IDs cannot be higher than 127` |
| Potion IDs | `0..31` vanilla (extendable via `PotionExtension` / `EndlessIDs`) | `ArrayIndexOutOfBoundsException` / overwritten potion effects |
| Enchantment IDs | `0..255` | `java.lang.IllegalArgumentException: Duplicate enchantment id!` |
| Entity DataWatcher | `0..31` per entity class | `java.lang.IllegalArgumentException: Duplicate id value for 27!` (`DataWatcher.func_75682_a`) |
| Global Entity IDs | `0..255` (`registerGlobalEntityID`; mod-local `registerModEntity` avoids cap) | Duplicate global entity ID crash |
| Dimension IDs | Unique signed int | Duplicate dimension registration crash |

- **Save-ID corruption:** Remapping IDs or toggling `NotEnoughIDs`/`EndlessIDs` on an existing save corrupts `level.dat` (`FML.ItemData`). Always back up the world first.
- **ID dumps:** NEI Data Dumps, EnderIO `<dumpRegistry modObjects="true" />` / `<dumpRegistery oreDictionary="true" />` (exact spelling `Registery`), EnderCore tooltips (`addRegistryNameTooltip=true`, `addOreDictionaryTooltips=true`), or `AntiIDConflict`.

## 3. FML 1.7.10 Lifecycle, Logs, Coremods & Server Safety
- Package namespace is `cpw.mods.fml.*` (not `net.minecraftforge.fml.*`).
- Active mod folders: `mods/` and `mods/1.7.10/`. Files ending in `.jar.disabled` are ignored.
- FML state codes: `U`=Unloaded, `L`=Loaded, `C`=Constructed, `H`=Pre-init, `I`=Init, `J`=Post-init, `A`=Available, `D`=Disabled, `E`=Errored (`UCHIJAAAA` = fully loaded).
- Logs are split across:
  - `logs/fml-client-latest.log` (or `fml-server-latest.log`) — full FML trace, coremod ASM messages, `UCHI*` table.
  - `logs/latest.log` — main runtime console log.
  - `logs/fml-junk-earlystartup.log` — very early launch/tweaker output.
- Benign `[ERROR]` noise to separate from real crashes: `Couldn't initialize twitch stream`, `Update check ... failed`, `Failed to download contributors list`, and Reika `expecting signature` notices.
- Coremod/ASM failures (`The instruction list was not found`, `NoClassDefFoundError`, `NoSuchMethodError`) indicate missing libraries (e.g., `CodeChickenCore`/`CodeChickenLib`) or incompatible bytecode transformers.
- **Client-only mods on dedicated servers:** crash with `NoClassDefFoundError: net/minecraft/client/...` (`@SideOnly(Side.CLIENT)`).
- **`config/forge.cfg` deletion footgun:** `B:removeErroringEntities` and `B:removeErroringTileEntities` silently delete ticking entities/TEs instead of crashing — leave `false` during debugging and never leave `true` blindly.
- **Java 8 & MultiMC `instance.cfg`:** `PermGen` is ignored on Java 8 (`Metaspace` is used instead). Prefer G1GC (`-XX:+UseG1GC`) and `-Dfml.readTimeout=90` on large packs.

## 4. MineTweaker3 / CraftTweaker 3.x, ModTweaker2, NEI & FTB Tweaks
Verified against `CraftTweaker-1.7.10-3.0.13.jar`:
- **Lifecycle (`minetweaker.mc1710.MineTweakerMod`):**
  - `onLoad` (`FMLPreInitializationEvent`): registers Forge/FML event handlers.
  - `onPostInit` (`FMLPostInitializationEvent`): registers class registries & `FuelTweaker`.
  - `onComplete` (`FMLLoadCompleteEvent`): rebuilds item & liquid registries -> logs `INFO: MineTweaker: Sucessfully built item registry` (sic, one `c`).
  - `onServerAboutToStart` (`FMLServerAboutToStartEvent`): loads and executes scripts (world load or `/mt reload`).
- **Signatures:**
  - `minetweaker.mods.nei.NEI`: `hide(IItemStack)`, `addEntry(IItemStack)`, `overrideName(IItemStack, String)`.
  - `minetweaker.api.recipes.IRecipeManager`: `addShaped(IItemStack, IIngredient[][], IRecipeFunction)` (no recipe-name string).
- **Comments & case sensitivity:** `.zs` files support `#`, `//`, and `/* ... */` comments. Bracket mod IDs **and** item names are case-sensitive (e.g., `<IC2:...>`, `<AWWayofTime:...>`, `<appliedenergistics2:item.ItemMultiMaterial:24>` vs `item.itemMultiMaterial`).
- **Log file:** `.minecraft/minetweaker.log` with `ERROR:`, `WARNING:`, and `INFO:` prefixes.
- **ModTweaker2 (`ModTweaker2-0.9.6.jar`):** verified mod packages: `appeng`, `auracascade`, `botania`, `botanicaladdons`, `chisel`, `exnihilo`, `extendedworkbench`, `extraUtils`, `factorization`, `forestry`, `ic2c`, `mariculture`, `mekanism`, `metallurgy`, `pneumaticcraft`, `railcraft`, `tconstruct`, `thaumcraft`, `thermalexpansion`. Verify exact handler signatures with `javap` and do a full restart after ModTweaker2 removals.
- **FTB Tweaks / gamemodes:** `modpack/gamemodes.json` defines `modes`, `default`, and `common` (`modpack/common/scripts/` + `modpack/<mode>/scripts/`).

## 5. Classic 1.7.10 Mod Configs
- **EnderIO 2.3 (`config/enderio/`):**
  - Never edit `*_Core.xml` / `*_Core.json` (overwritten on launch). Edit `*_User.xml` / `*_User.json`.
  - EnderIO JSON files (e.g., `PoweredSpawnerConfig_Core.json`) allow `//` comments — strip comments before strict JSON parsing.
  - Disable a whole group with `<recipeGroup name="Forestry" enabled="false"/>`; disable one recipe with an empty `<recipe name="CertusQuartzOre"/>`.
  - `PoweredSpawnerConfig_User.json`: `costMultiplier` overrides matching entities; adding a `blackList` section **completely replaces** the core blacklist.
  - `OreDictionaryPreferences_User.xml`: pins machine OreDict outputs.
- **CoFHCore worldgen:** `config/cofh/world/*.json` (e.g., `Vanilla.json`, `ThermalFoundation-Ores.json`).
- **AOBD (`config/aobd.cfg`):** per-ore/per-mod toggles (`B:"Disable All"`, per-mod booleans). Also check `fodc.cfg` (`OreDictionaryConverter`) when unifying metals/dusts.
- **LootBags 2.0.17 (`config/Lootbags_BagConfig.cfg`):**
  - Verified against `mal.lootbags.Bag.populateBag()` (bytecode `0..583`).
  - Map key is `modid + itemName + damage` (+ NBT string **only** for `ItemEnchantedBook`).
  - Duplicate whitelist rows subtract the prior weight and overwrite (last row wins; no `fixed`-mode index suffix).
  - Missing items log `Whitelisted Content Item <modid>:<item> is NULL.` / `Blacklisted Content Item ... is NULL.`.

## 6. Reika's Mods (`config/Reika/` & `DragonAPI`)
- Signed JARs (`META-INF/REIKAKEY.SF`/`.DSA`): do not modify or repack.
- Version-lock all Reika mods by numeric major version (`V21a`, `V21b`, `V21c` legitimately coexist under `V21`; mixing `V21` and `V22` crashes).
- **`DragonAPI.cfg`** contains only `"client specific"` and `"control setup"` (including network `I:"Sync Packet ID"=182`, hash check, null-ItemStack guard, sanity checks) — **not** biome/potion/enchant/dimension ID blocks.
- Mod-specific configs like **`ChromatiCraft.cfg`** hold `"biome ids"`, `"dimension biome ids"`, `"enchantment ids"`, `"other ids"` (`Dimension ID`, `Chromastone Material ID`), and `"potion ids"` using **`S:`** string prefixes (e.g., `S:"Ender Forest Biome ID"=47`).
- `*_PackModifications.cfg`: one entry per line as `Description` or `Description:Reason`. Lines missing a description or containing **more than one colon** throw an exception. `//` starts comments.
- `.classdata` files in `.minecraft/` are normal DragonAPI/Reika runtime dumps.

## 7. Optimization & ID-Extension Stacks (Legacy vs. Modern GTNH)
- **Legacy stack:** Java 8 (`1.8.0_*`) + `OptiFine` + `FastCraft` (+ `NotEnoughIDs` / `PotionExtension`).
- **Modern GTNH stack:** `LWJGL3ify` (Java 17/21) + `Angelica` + `ArchaicFix` (`0.7.0+`) + `GTNHLib` (+ `EndlessIDs`).
- **Hard incompatibilities (`[VERIFIED via web docs]`):** `Angelica` is permanently incompatible with `OptiFine`, `FastCraft`, and `BetterFPS`. `LWJGL3ify` is incompatible with `OptiFine`.
- **DragonAPI caution:** Legacy Reika builds assume Java 8 / LWJGL 2; pairing `DragonAPI` with `Angelica`/`LWJGL3ify` requires up-to-date compatible builds/patches tested on a backed-up copy.
