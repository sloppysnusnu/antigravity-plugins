# RetroFuturaGradle & `CleanroomMC/ForgeDevEnv` Setup

## 1. Template & Repository
- **Template:** `https://github.com/CleanroomMC/ForgeDevEnv` (active Java template, formerly `TemplateDevEnv`).
- **RFG plugin:** `com.gtnewhorizons.retrofuturagradle` (`2.0.x` — check the template's current version rather than pinning an old patch).
- **Cleanroom Maven:** `https://maven.cleanroommc.com` (hosts MixinBooter and Cleanroom libraries).
- **Feature toggles (`gradle.properties`):** Inspect the cloned `gradle.properties` directly for exact keys (typically `mod_id`, `mod_version`, `root_package`, `use_mixins`, `use_coremod`, `use_access_transformer`, `use_assetmover`). Only enable `use_coremod` if you truly need an `IFMLLoadingPlugin` (MixinBooter 11+/12+ does not need a coremod class for Mixin loading).

## 2. Java Toolchain & Compilation
Compile Java 8 bytecode while running Gradle on JDK 17+. Do **not** pin `JvmVendorSpec`:
```groovy
java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(8))
    }
    withSourcesJar()
}

tasks.withType(JavaCompile).configureEach {
    options.encoding = 'UTF-8'
}
```
- **Cleanroom Loader / Java 21+/25 compatibility:** Even though bytecode targets Java 8, avoid removed/encapsulated JDK internals (`sun.misc.Unsafe` / `sun.misc.*`, `javax.xml.bind.*`, Nashorn, `setAccessible(true)` on `java.base` internals) unless explicitly guarded for Cleanroom/Fugue.
- **Choosing Gradle's JDK on Windows (PS 5.1):**
  ```powershell
  $env:JAVA_HOME = 'C:\Program Files\Java\jdk-17'
  .\gradlew build
  ```
  Or pass `'-Dorg.gradle.java.home=C:\Program Files\Java\jdk-17'` (always single-quote `-D`/`-P` flags in PowerShell 5.1 so dots are not parsed as arguments).

## 3. Dependencies (`rfg.deobf` & `modUtils.enableMixins`)
```groovy
repositories {
    maven { url 'https://maven.cleanroommc.com' }
    maven { url 'https://cursemaven.com' }
}

dependencies {
    def mixinBooter = modUtils.enableMixins('zone.rong:mixinbooter:12.5', 'mixins.mymod.refmap.json')
    implementation(mixinBooter) { transitive = false }
    annotationProcessor(mixinBooter) { transitive = false }

    // Deobfuscate runtime/compile mod dependencies (replaces FG deobfCompile / fg.deobf)
    compileOnly rfg.deobf('curse.maven:example-mod-123456:7654321')
}
```
- Match `zone.rong:mixinbooter:<ver>` to your target modpack (or latest stable `12.x`). Always verify against `ForgeDevEnv`'s own `build.gradle` syntax after cloning.
- Always set `transitive = false` on MixinBooter to avoid leaking internal libraries into your classpath.

## 4. `minecraft` Block & Dev Run Flags
```groovy
minecraft {
    mcVersion = '1.12.2'
    useDependencyAccessTransformers = true

    def args = ["-ea:${project.group}"]
    if (project.findProperty('use_mixins')?.toBoolean()) {
        args << '-Dmixin.hotSwap=true'
        args << '-Dmixin.checks.interfaces=true'
        args << '-Dmixin.debug.export=true'
    }
    extraRunJvmArguments.addAll(args)
}
```
- `-Dmixin.debug.export=true` writes transformed classes to `run/.mixin.out/` so you can inspect the exact post-Mixin bytecode with `javap -c`.

## 5. Build, Cache & Deploy Notes (Windows PS 5.1)
- Run `.\gradlew --stop` if Gradle keeps a stale JDK daemon or cached file lock.
- Use `build\libs\<modid>-<version>.jar` (the reobfuscated jar) for deployment—never `*-dev.jar`, `*-sources.jar`, or `*-javadoc.jar`.
- Quote paths with spaces (e.g., `c:\Games\MultiMC\instances\My Pack\.minecraft\mods\`).
