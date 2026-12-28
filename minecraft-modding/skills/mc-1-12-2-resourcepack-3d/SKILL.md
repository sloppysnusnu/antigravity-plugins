---
name: mc-1-12-2-resourcepack-3d
description: >-
  Use when creating, editing, auditing, or repacking Minecraft 1.12.2 resource
  pack .zip files, 3D JSON models, or OptiFine G5 textures (emissive _e, CTM,
  CIT, LabPBR, animations, z-fighting, cullface, auto-UV).
---

# Minecraft 1.12.2 + OptiFine G5 Resource Pack & 3D Model Rules

Targets `pack_format: 3` (Minecraft 1.12–1.12.2) with **Forge 14.23.5** and **`OptiFine_1.12.2_HD_U_G5`**.
For detailed UV math, `forge_marker: 1` blockstate overrides, emissive `_e` parity, CTM/CIT/LabPBR paths, and texture craft rules, read [`references/optifine-and-3d-details.md`](references/optifine-and-3d-details.md).

## 1. Archive & Path Rules
- Package `.zip` packs with **POSIX forward slashes (`/`)** only (never .NET `ZipFile.CreateFromDirectory`, which emits Windows `\` that MC 1.12.2 ignores).
- Keep all asset paths strictly **lowercase** (`net.optifine.util.ResUtils` skips non-lowercase paths).
- Write to `<pack>.zip.tmp`, validate, then atomically replace (`os.replace`).
- Root `pack.mcmeta` must declare `"pack_format": 3`.

## 2. Core 3D JSON Model Guardrails
- **`cullface`:** Valid only on outer boundary faces (`north` `z<=0`, `south` `z>=16`, `west` `x<=0`, `east` `x>=16`, `down` `y<=0`, `up` `y>=16`, including protruding exterior relief). Never put `cullface` on **recessed** (`0 < coord < 16`) or interior faces, and only use valid face names (`north`, `south`, `west`, `east`, `down`, `up`).
- **Z-fighting:** Never leave two visible faces coplanar with positive overlap area; separate collars/hoops/crossbars mathematically (or inset `0.01–0.05`).
- **Coordinate & UV hard limits:** `from`/`to` within **`[-16, 32]`** (`from[i] <= to[i]`); explicit `"uv"` numeric within **`[0, 16]`**.
- **Rotation constraints (1.12.2):** Element `rotation.angle` strictly in **`{-45, -22.5, 0, 22.5, 45}`** on one axis (`x`/`y`/`z`) with `origin: [x, y, z]`. Face texture `rotation` strictly in `{0, 90, 180, 270}`. Verify facing (`west: {}` vs `north: {}`) against the mod JAR's `blockstates/*.json`.
- **Lighting:** `"ambientocclusion": false` on thin/glowing/translucent geometry; `"shade": false` on glowing/emissive elements.
- **OptiFine 1.12.2 G5 path split:** Use **`mcpatcher/ctm/`** and **`mcpatcher/cit/`** (NOT 1.13+ `optifine/ctm/` or `optifine/cit/`), and `optifine/emissive.properties` (`suffix.emissive=_e`).

## 3. Automated Validation
Run [`scripts/check_resourcepack.py`](./scripts/check_resourcepack.py) via explicit interpreter against any 1.12.2 resource pack `.zip`:

```powershell
python -B "$env:USERPROFILE\.gemini\config\plugins\minecraft-modding\skills\mc-1-12-2-resourcepack-3d\scripts\check_resourcepack.py" "<path-to-pack.zip>" --models-prefix "assets/alchemistry/models/block/"
```

Checks: backslash paths, non-lowercase asset paths, `pack.mcmeta` (`pack_format == 3`), 1.12.2 `optifine/ctm|cit` path traps, JSON/mcmeta syntax, mathematical z-fighting (axis-aligned elements; rotated elements with `angle != 0` are excluded from z-fight and recessed-cullface checks), inverted/OOB `from..to`, numeric `[0, 16]` UVs, valid `cullface` names & recessed-face checks, face/element rotation validity, unresolved `#texture` keys, narrow auto-UV counts, and PNG `.mcmeta` animation strip divisibility.

- **Multi-domain audits:** For large multi-mod packs (10+ namespaces or 500+ files), split reviews across parallel domain-focused critics instead of one monolithic pass.
