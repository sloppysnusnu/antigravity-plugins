# Migrating ForgeGradle 2/3/5 -> RetroFuturaGradle (1.12.2)

New mods must start from `CleanroomMC/ForgeDevEnv`. Use this checklist only when migrating an existing legacy ForgeGradle repository.

1. **Back up & clean:** Commit clean git state; delete `.gradle/` and `build/`.
2. **Upgrade Gradle wrapper:** Switch `gradle/wrapper/gradle-wrapper.properties` to Gradle `8.x` (matching `CleanroomMC/ForgeDevEnv`). Run Gradle on JDK 17+.
3. **Replace plugin & `buildscript`:**
   - Remove legacy `net.minecraftforge.gradle:ForgeGradle` `buildscript` dependency and `apply plugin: 'net.minecraftforge.gradle'`.
   - Remove legacy `org.spongepowered:mixingradle` plugin.
   - Add `id 'com.gtnewhorizons.retrofuturagradle' version '2.0.x'` (check latest in `CleanroomMC/ForgeDevEnv`) in `plugins {}` and configure `pluginManagement` in `settings.gradle` (per `ForgeDevEnv`).
4. **Update `java` toolchain:** Set `JavaLanguageVersion.of(8)` without pinning `JvmVendorSpec`, and set `options.encoding = 'UTF-8'`.
5. **Convert `minecraft {}` block:**
   - Replace `version = '1.12.2-14.23.5.2847'` and `mappings = ...` with RFG's `mcVersion = '1.12.2'`, `mcpMappingChannel`, and `mcpMappingVersion` (check `ForgeDevEnv`'s `gradle.properties`).
   - Move `runDir` / JVM args to `extraRunJvmArguments`.
   - Set `useDependencyAccessTransformers = true` if using ATs from dependencies.
6. **Update `dependencies {}`:**
   - `compile` -> `implementation` (or `api` if exposed in your public API).
   - `provided` -> `compileOnly`.
   - `deobfCompile` / `deobfProvided` / `fg.deobf(...)` -> `rfg.deobf(...)`.
   - Add Cleanroom Maven (`https://maven.cleanroommc.com`).
   - Replace `MixinGradle` dependency/refmap setup with `modUtils.enableMixins('zone.rong:mixinbooter:<ver>', 'mixins.<modid>.refmap.json')` passed to `implementation` and `annotationProcessor` (`transitive = false`).
7. **Update Mixin registration (if targeting MixinBooter 11+/12+):**
   - Replace deprecated `IEarlyMixinLoader` / `ILateMixinLoader` with `MANIFEST.MF` `'MixinConfigs'` (or `'MixinConnector'` using `ModDiscoverer`).
   - Remove `FMLCorePlugin` manifest attribute if the coremod only existed for early mixin loading.
8. **Check `processResources` & `jar`:** Ensure `mcmod.info` / `pack.mcmeta` token expansion matches your `gradle.properties` keys and `jar.manifest.attributes` includes `MixinConfigs` / `MixinConnector` and `FMLAT` (if using an access transformer).
9. **Build & verify:** Run `.\gradlew --stop` then `.\gradlew build`, inspect the reobfuscated jar in `build\libs\`, and run `scripts/check_mod_project.ps1`.
