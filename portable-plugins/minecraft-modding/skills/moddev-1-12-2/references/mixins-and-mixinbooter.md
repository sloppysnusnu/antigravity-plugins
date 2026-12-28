# Mixins & MixinBooter (1.12.2)

Verified against `!mixinbooter-12.5.jar` via `javap`.

## 1. MixinBooter 11+/12+ Registration (Default)
MixinBooter 11+ removes the early/late loader split and marks `IEarlyMixinLoader` and `ILateMixinLoader` as `@Deprecated`. Register Mixin configs via `MANIFEST.MF` instead:

### Option A: Static `MixinConfigs` (most mods)
```groovy
jar {
    manifest {
        attributes(
            'MixinConfigs': 'mixins.mymod.json' // comma-separated ONLY (MixinPlatformAgentDefault.prepare splits on ",")
        )
    }
}
```

### Option B: Conditional `MixinConnector`
```java
package com.example.mymod;

import org.spongepowered.asm.mixin.Mixins;
import org.spongepowered.asm.mixin.connect.IMixinConnector;
import zone.rong.mixinbooter.service.ModDiscoverer;

public class MyMixinConnector implements IMixinConnector {
    @Override
    public void connect() {
        Mixins.addConfiguration("mixins.mymod.json");
        if (ModDiscoverer.isModPresent("somemodid")) {
            Mixins.addConfiguration("mixins.mymod.somemod.json");
        }
    }
}
```
```groovy
jar {
    manifest {
        attributes('MixinConnector': 'com.example.mymod.MyMixinConnector')
    }
}
```
- `ModDiscoverer` also provides `isModVersionInRange(String modid, String range)` and `getModVersion(String modid)`.
- Do not call `Loader.isModLoaded(...)` inside `IMixinConnector.connect()` (too early in startup); use `ModDiscoverer`.

## 2. Bundled Libraries (MixinBooter 12.5)
- **MixinExtras** (bundled): prefer `@WrapOperation`, `@ModifyExpressionValue`, `@WrapWithCondition`, `@ModifyReturnValue`, and `@Local` over `@Overwrite` or `@Redirect` (which conflict when two mods target the same call site).
- **MixinSquared (runtime shim only):** `!mixinbooter-12.5.jar` does **not** bundle compile-time `com.bawnorton.mixinsquared.*` classes; it includes only a runtime ASM shim (`zone.rong.mixinbooter.fb.MixinSquared`) rewriting onto `org.spongepowered.asm.mixin.edit.MixinEdits`. (If adding MixinSquared as a compile dependency, note `MixinCanceller` is an **interface**, not an annotation.)

## 3. Mixin JSON Checklist
```json
{
  "required": true,
  "minVersion": "0.8",
  "package": "com.example.mymod.mixin",
  "refmap": "mixins.mymod.refmap.json",
  "target": "@env(DEFAULT)",
  "compatibilityLevel": "JAVA_8",
  "mixins": ["MixinCommonTarget"],
  "client": ["MixinClientOnlyTarget"],
  "server": []
}
```
- Split client-only targets into `"client"` so dedicated servers never load client classes.
- Use `"required": false` (or `require = 0` on an injector) only when intentionally optional; prefer failing loudly during development.
- Ensure `"refmap"` matches the filename passed to `modUtils.enableMixins(...)` and verify the generated `*.refmap.json` exists inside the built production jar.

## 4. Remapping & Naming Hygiene
- Prefix every added field and helper method with `<modid>$...` and annotate with `@Unique` to prevent name collisions with target classes or other mixins.
- **Never** blindly add `remap = false` to mixins targeting Minecraft/Forge classes or modded subclasses overriding vanilla/SRG methods (`update()` -> `func_73660_a()`, `readFromNBT()` -> `func_145839_a()`). Only set `remap = false` on non-SRG mod methods (or use per-annotation `remap = false`).
- Check the generated `*.refmap.json` inside `build\libs\<mod>.jar` to confirm vanilla/Forge targets resolved to SRG names (`func_*`, `field_*`).
- Never put `@Mixin` classes in a package that normal mod code imports or references directly; use a separate duck interface if you need to call a mixin-added method.
- Do not `@Shadow` a field declared on a superclass from a subclass `@Mixin` (`MixinPreProcessorStandard.attachFields` only checks declared fields on the target class and throws `InvalidMixinException` at boot). Either target the declaring superclass with a separate `@Accessor` mixin or avoid `@Shadow` (e.g., use `Display.getWidth()`/`Display.getHeight()` with normalized `[0..1]` ortho).
- **Standalone `javac` with MixinBooter on classpath:** Pass `-proc:none` to `javac` when compiling outside Gradle—otherwise `MixinExtrasAP` fails with `NoClassDefFoundError: org/objectweb/asm/tree/MethodNode`.

## 5. Legacy MixinBooter `<= 10` Fallback
Only when supporting modpacks stuck on MixinBooter 8–10:
- **Early (vanilla/Forge):** implement `IEarlyMixinLoader` alongside an `IFMLLoadingPlugin` coremod (`FMLCorePlugin` manifest attribute).
- **Late (other mods):** implement `ILateMixinLoader` (no coremod needed). Do **not** also annotate an `ILateMixinLoader` with `@MixinLoader` — MixinBooter 12.5 discovers both separately (`LoadControllerMixin.beforeConstructing`) and instantiates/registers the config twice.
- Both are `@Deprecated` in MixinBooter 12.5 and should not be used for new mods targeting 11+/12+.
- **Verify exact SRG names from Forge:** Extract `deobfuscation_data-1.12.2.lzma` inside `forge-1.12.2-*-universal.jar` (via Python `zipfile` + `lzma`) instead of guessing SRG `func_*`/`field_*` names.
