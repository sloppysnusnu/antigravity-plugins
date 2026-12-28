---
name: fabric-moddev-1-21
description: >-
  Use when creating, porting, building, or auditing a Minecraft 1.21.x Fabric
  mod (Fabric Loom, JDK 21, Yarn/Mojang javap verification, fabric.mod.json,
  Mixins; not Forge/NeoForge or 1.12.2).
---

# Minecraft 1.21.x Fabric Mod Development

## 1. Toolchain & Version Lookup
- **JDK 21 (portable)**: Configure Gradle Java toolchains in `build.gradle`:
  ```groovy
  java {
      toolchain { languageVersion = JavaLanguageVersion.of(21) }
      withSourcesJar()
  }
  ```
  Do **not** hardcode machine-specific JDK paths in committed `gradle.properties`. On Windows where default `java` may be JDK 8, set `$env:JAVA_HOME` in the shell session before running `.\gradlew.bat`.
- **Never guess Fabric versions**: Query live metadata before editing `gradle.properties`:
  - Yarn: `https://meta.fabricmc.net/v2/versions/yarn/<mc_version>`
  - Loader: `https://meta.fabricmc.net/v2/versions/loader/<mc_version>`
  - Fabric API: `https://maven.fabricmc.net/net/fabricmc/fabric-api/fabric-api/maven-metadata.xml`
  - Fabric Loom: `https://maven.fabricmc.net/fabric-loom/fabric-loom.gradle.plugin/maven-metadata.xml`
- **Loom / Gradle compatibility**: When bumping `loom_version`, check Loom's minimum Gradle version from its release notes or variant error and update `gradle/wrapper/gradle-wrapper.properties` accordingly.
- **Mappings**: Loom supports Yarn (`net.fabricmc:yarn:<ver>:v2`) and official Mojang mappings (`loom.officialMojangMappings()`). Default to Yarn unless the project already uses Mojang mappings.
- **Compiler lint**: Prefer `-Xlint:all,-processing` in `tasks.withType(JavaCompile)`. Only add `-Werror` if you also handle Mixin/1.21.x deprecation warnings with targeted `@SuppressWarnings`.

## 2. Verify 1.21.x Bytecode with `javap`
Never guess method or field signatures across 1.21.x minor versions. Filter `.gradle/loom-cache` by the **current** MC/Yarn version string (avoid bare `Select-Object -First 1` on stale caches; note `splitEnvironmentSourceSets()` uses `minecraft-common-*` / `minecraft-clientOnly-*` instead of `minecraft-merged-*`):
```powershell
$jar = Get-ChildItem -Path ".\.gradle\loom-cache" -Recurse -Filter "minecraft-*-1.21.11*.jar" |
    Where-Object { $_.Name -notmatch "sources" } | Select-Object -First 1 -ExpandProperty FullName
& "$env:JAVA_HOME\bin\javap.exe" -p -cp $jar net.minecraft.server.network.ServerPlayerEntity
```
Notable 1.21.x API changes:
- `Identifier.of(namespace, path)` replaces `new Identifier(...)`.
- ItemStack NBT replaced by Data Components (`DataComponentTypes`).
- Legacy `PacketByteBuf` networking replaced by `CustomPayload` + `PayloadTypeRegistry`.
- 1.21.2 -> 1.21.11 Yarn renames: `getServerWorld()` -> `getEntityWorld()`, `velocityModified` -> `velocityDirty`, `startRiding(Entity, boolean)` -> `startRiding(Entity, boolean, boolean)`.

## 3. `fabric.mod.json`, Environments & Mixins
- **Environment**:
  - `"environment": "*"` — loads on both dedicated servers and client/integrated servers (singleplayer/LAN). For vanilla-client-compatible mods that still work in singleplayer, use `"*"` with only a `"main"` entrypoint and zero custom registries, packets, or client imports.
  - `"environment": "server"` — dedicated-server-only (will not load in singleplayer).
- **Split source sets**: For mods with client code, enable `loom { splitEnvironmentSourceSets() }` to enforce compile-time client/server isolation.
- **Mixins**: Declare `*.mixins.json` in `fabric.mod.json` `"mixins"`. Prefer MixinExtras (bundled with Fabric Loader 0.15+: `@ModifyExpressionValue`, `@WrapOperation`, `@WrapWithCondition`) over `@Overwrite` or brittle `@Redirect`.

## 4. Verification Workflow
1. **Versions**: Confirm `gradle.properties` and `fabric.mod.json` `depends` (`minecraft`, `fabricloader`, `java`) match target 1.21.x.
2. **Bytecode**: Verify any uncertain 1.21.x MC/Yarn signatures with `javap -p`.
3. **Build**: Run `.\gradlew.bat build --no-daemon` (Windows PS 5.1: no `&&`/`||`, quote `-P`/`-D` args) and confirm exit code `0`.
4. **Inspect remapped JAR**: In `build/libs/`, pick the remapped production JAR (`<archives_base_name>-<version>.jar`, **not** `*-dev.jar` or `*-sources.jar`) and run `& "$env:JAVA_HOME\bin\jar.exe" tf <jar>` to verify compiled classes, expanded `fabric.mod.json`, any `*.mixins.json` / `*.refmap.json`, and zero accidental client classes in server-only mods.

## References
- Server-side vanilla-client-compatible entity/anchor patterns: [vanilla-compat-patterns.md](references/vanilla-compat-patterns.md)
