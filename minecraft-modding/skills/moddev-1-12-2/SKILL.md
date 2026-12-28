---
name: moddev-1-12-2
description: >-
  Use when creating, configuring, migrating, debugging, or auditing a Minecraft
  1.12.2 Forge/Cleanroom Java mod workspace, RFG/Gradle build, or MixinBooter
  setup (pair with any repo-specific *-dev skill when present).
---

# 1.12.2 Java Mod Development (RFG & CleanroomMC)

Always default to **RetroFuturaGradle (RFG)** and **`CleanroomMC/ForgeDevEnv`** for Minecraft 1.12.2 Java mods. Never scaffold new mods on legacy ForgeGradle 2/3/5. Pair this skill with any repository-specific `*-dev` skill when working inside a mod that has one.

## 1. Non-Negotiable Defaults
- **Template & language:** Java only, scaffolded from `CleanroomMC/ForgeDevEnv` (formerly `TemplateDevEnv`).
- **Build plugin:** `com.gtnewhorizons.retrofuturagradle` (`2.0.x`). Keep the template's pinned Gradle wrapper and RFG versions current rather than hardcoding stale patch versions.
- **Bytecode & JDK policy:**
  - Compile **Java 8 bytecode** (`JavaLanguageVersion.of(8)`) so the jar works on both Forge + Java 8 and Cleanroom Loader + Java 21+/25.
  - Run Gradle on **JDK 17+**.
  - **Do not pin `JvmVendorSpec`** (e.g., avoid `JvmVendorSpec.AZUL`) so any locally installed JDK (Adoptium, Oracle, Zulu) works without extra downloads.
  - Force UTF-8 compilation (`options.encoding = 'UTF-8'`).
- **MixinBooter default:** Target MixinBooter **11+/12+** manifest-driven registration (`MixinConfigs` or `MixinConnector` in `MANIFEST.MF`). Do not introduce deprecated `IEarlyMixinLoader` / `ILateMixinLoader` on new mods unless supporting MixinBooter `<= 10`.

## 2. Standard Workflow (New Mod / Edit / Build / Deploy)
1. **Scaffold:** Use/clone `CleanroomMC/ForgeDevEnv`, then inspect its actual `gradle.properties` and `build.gradle` before editing keys.
2. **Inspect target bytecode first:** Before writing Mixins or cross-mod compatibility code, inspect the target `.jar` with `javap -c -p` (read the **full enclosing method** from start to return—see [`1-12-2-mod-mechanics.md`](../modpack-1-12-2/references/1-12-2-mod-mechanics.md)). Never guess SRG names, descriptor signatures, or private fields from memory.
3. **Build (Windows PowerShell 5.1):** Run `.\gradlew build` (quote `-D`/`-P` args as `'-Dfoo=bar'`; never use `&&`/`||`).
4. **Verify artifact:** Check the **reobfuscated** production jar in `build\libs\` (not `-dev`, `-sources`, or `-javadoc`) contains compiled classes, `mixins.<modid>.json`, generated `*.refmap.json` (with SRG entries), `mcmod.info`, and expected `MANIFEST.MF` attributes.
5. **Deploy to instance:** Copy only the production jar into `<instance>\.minecraft\mods\` and delete any older version of the same mod jar. Verify against a fresh launch log (see [`modpack-1-12-2`](../modpack-1-12-2/SKILL.md)).

## 3. Core Coding & Mixin Guardrails
- **Side safety:** Never reference `net.minecraft.client.*` (`Minecraft`, `GuiScreen`, `Render*`, `ModelLoader`) from common code or unconditional imports. Isolate behind `@SidedProxy` or `@EventBusSubscriber(Side.CLIENT)` and check `!world.isRemote` for logical-server mutations.
- **Non-invasive Mixins:** Prefer bundled **MixinExtras** injectors (`@WrapOperation`, `@ModifyExpressionValue`, `@WrapWithCondition`, `@ModifyReturnValue`, `@Local`) over `@Overwrite` or brittle `@Redirect`. When modifying another mod's mixin, see `mixins-and-mixinbooter.md` (MixinBooter 12.x exposes a runtime MixinSquared shim onto `MixinEdits`, not compile-time MixinSquared).
- **Registries:** Register all blocks, items, recipes, sounds, biomes, and entities through `RegistryEvent.Register<T>` (never `GameRegistry.register` or `preInit`).
- **Thread & network safety:** Never mutate world/entity state on the Netty thread inside `IMessageHandler`; schedule via `addScheduledTask(...)` and validate distance/permissions on the server.
- **Fail fast & cleanly:** In CraftTweaker2 hooks, validate inputs and report via `CraftTweakerAPI.logError` instead of throwing uncaught NPEs or silently no-oping.
- **Addon skill separation:** When writing companion skills for a custom modpack addon mod, split them into `<mod>` (pack scripts, configs, recipes, runtime checks—no Java/Mixin/build details) and `<mod>-dev` (source architecture, Mixins, build/test/deploy) with symmetrical cross-references in both frontmatter `description` fields.
- **Standalone feature-scoped Mixin mods:** Keep unrelated client/model Mixin patches in their own minimal standalone `clientSideOnly = true` mod jar (with a bundled fallback blockstate/model when pairing with a resource pack) rather than bundling them into an unrelated utility mod.

## 4. Detailed References (Progressive Disclosure)
- [rfg-and-forgedevenv.md](./references/rfg-and-forgedevenv.md): `ForgeDevEnv` layout, `gradle.properties`, toolchains, `rfg.deobf`, `modUtils.enableMixins`, Cleanroom/Java 21+ safety, and Windows PS 5.1 notes.
- [mixins-and-mixinbooter.md](./references/mixins-and-mixinbooter.md): MixinBooter 11+/12+ `MixinConfigs` / `IMixinConnector` / `ModDiscoverer`, MixinExtras & MixinSquared, Mixin JSON/refmap hygiene, and legacy `<= 10` fallback.
- [forge-1-12-2-patterns.md](./references/forge-1-12-2-patterns.md): Full-stack patterns—sides/proxies, registries/models, TileEntities/NBT/capabilities, networking, GUI/Container, rendering/TESR, worldgen, CraftTweaker2, and `@Config`.
- [forgegradle-to-rfg.md](./references/forgegradle-to-rfg.md): Checklist for migrating existing ForgeGradle 2/3/5 projects to RetroFuturaGradle.

## 5. Verification Script
Run [check_mod_project.ps1](./scripts/check_mod_project.ps1) (read-only; add `-Strict` to fail on warnings):
```powershell
powershell -ExecutionPolicy Bypass -File "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\moddev-1-12-2\scripts\check_mod_project.ps1" -ProjectRoot "."
```
- **Optional invariant ledger (`100x verify`):** For stateful mod logic (coolant accumulators, energy/resource drain, scheme matching), you can optionally track code-hashed invariants in `verify/ledger.tsv` via the standalone `100x verify` CLI (`100x verify status` / `run` / `sync`; no plugin enablement needed). Skip for simple glue code.
