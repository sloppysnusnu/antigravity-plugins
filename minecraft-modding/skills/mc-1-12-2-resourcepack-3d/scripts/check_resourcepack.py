#!/usr/bin/env python3
"""Zero-dependency validator for Minecraft 1.12.2 + OptiFine G5 resource pack .zip files."""
import argparse
import json
import struct
import sys
import zipfile

VALID_ELEM_ANGLES = {-45, -22.5, 0, 22.5, 45}
VALID_FACE_ROTS = {0, 90, 180, 270}
VALID_AXES = {"x", "y", "z"}
VALID_FACES = {"north", "south", "west", "east", "down", "up"}


def is_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def read_png_dims(data: bytes):
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    w, h = struct.unpack(">II", data[16:24])
    return w, h


def find_zfighting(elements):
    faces = []
    for i, el in enumerate(elements):
        rot = el.get("rotation")
        if (isinstance(rot, dict) and rot.get("angle", 0) != 0) or "from" not in el or "to" not in el:
            continue
        x1, y1, z1 = el["from"]
        x2, y2, z2 = el["to"]
        x1, x2 = min(x1, x2), max(x1, x2)
        y1, y2 = min(y1, y2), max(y1, y2)
        z1, z2 = min(z1, z2), max(z1, z2)
        for f, fv in el.get("faces", {}).items():
            if f == "north":
                faces.append((i, f, z1, (x1, x2), (y1, y2)))
            elif f == "south":
                faces.append((i, f, z2, (x1, x2), (y1, y2)))
            elif f == "west":
                faces.append((i, f, x1, (z1, z2), (y1, y2)))
            elif f == "east":
                faces.append((i, f, x2, (z1, z2), (y1, y2)))
            elif f == "down":
                faces.append((i, f, y1, (x1, x2), (z1, z2)))
            elif f == "up":
                faces.append((i, f, y2, (x1, x2), (z1, z2)))
    hits = []
    for a in range(len(faces)):
        ia, fa, pa, (au1, au2), (av1, av2) = faces[a]
        for b in range(a + 1, len(faces)):
            ib, fb, pb, (bu1, bu2), (bv1, bv2) = faces[b]
            if ia == ib or fa != fb or abs(pa - pb) > 1e-4:
                continue
            ou = min(au2, bu2) - max(au1, bu1)
            ov = min(av2, bv2) - max(av1, bv1)
            if ou > 1e-4 and ov > 1e-4:
                hits.append((ia, ib, fa, round(pa, 3), round(ou * ov, 2)))
    return hits


def check_cullface(el):
    """Flag cullface on recessed faces (0 < coord < 16) and invalid cullface names."""
    recessed = []
    invalid = []
    x1, y1, z1 = el["from"]
    x2, y2, z2 = el["to"]
    ok = {
        "north": z1 <= 1e-3,
        "south": z2 >= 16.0 - 1e-3,
        "west": x1 <= 1e-3,
        "east": x2 >= 16.0 - 1e-3,
        "down": y1 <= 1e-3,
        "up": y2 >= 16.0 - 1e-3,
    }
    for f, fv in el.get("faces", {}).items():
        if not isinstance(fv, dict):
            continue
        cf = fv.get("cullface")
        if cf is None:
            continue
        if not isinstance(cf, str) or cf not in VALID_FACES:
            invalid.append((f, cf))
        elif not ok[cf]:
            recessed.append((f, cf))
    return recessed, invalid


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("zip_path", help="Path to 1.12.2 resource pack .zip")
    ap.add_argument(
        "--models-prefix",
        default="assets/",
        help="Prefix for deep model checks (default: assets/)",
    )
    args = ap.parse_args()

    errors = []
    warnings = []
    narrow_auto_uv = 0

    try:
        zf_handle = zipfile.ZipFile(args.zip_path, "r")
    except (FileNotFoundError, OSError, zipfile.BadZipFile) as exc:
        print(f"ERROR: Could not open resource pack zip '{args.zip_path}': {exc}", file=sys.stderr)
        sys.exit(2)

    with zf_handle as z:
        names = z.namelist()
        name_set = set(names)

        # 1. Backslashes & lowercase paths & 1.12.2 OptiFine G5 path traps
        bs = [n for n in names if "\\" in n]
        if bs:
            errors.append(f"BACKSLASH PATHS: {len(bs)} (e.g. {bs[0]})")

        upper_assets = [
            n for n in names if n.startswith("assets/") and n != n.lower()
        ]
        if upper_assets:
            warnings.append(
                f"NON-LOWERCASE ASSET PATHS ({len(upper_assets)}, ResUtils skips): {upper_assets[0]}"
            )

        bad_of = [
            n
            for n in names
            if n.startswith(("assets/minecraft/optifine/ctm/", "assets/minecraft/optifine/cit/"))
        ]
        if bad_of:
            errors.append(
                f"OPTIFINE 1.12.2 G5 TRAP: use mcpatcher/ctm/ or mcpatcher/cit/, not optifine/ ({bad_of[0]})"
            )

        # 2. pack.mcmeta
        if "pack.mcmeta" not in name_set:
            errors.append("MISSING pack.mcmeta")
        else:
            try:
                meta = json.loads(z.read("pack.mcmeta").decode("utf-8-sig"))
                pf = meta.get("pack", {}).get("pack_format")
                if pf != 3:
                    warnings.append(f"pack_format={pf} (expected 3 for MC 1.12.2)")
            except Exception as e:
                errors.append(f"pack.mcmeta JSON ERROR: {e}")

        # 3. JSON / mcmeta syntax + animation strips + model checks
        for n in sorted(names):
            if n.endswith("/"):
                continue
            if n.endswith(".json") or n.endswith(".mcmeta"):
                try:
                    data = json.loads(z.read(n).decode("utf-8-sig"))
                except Exception as e:
                    errors.append(f"JSON ERROR {n}: {e}")
                    continue

                if n.endswith(".png.mcmeta") and isinstance(data, dict) and "animation" in data:
                    png = n[:-7]
                    if png in name_set:
                        dims = read_png_dims(z.read(png))
                        if dims:
                            w, h = dims
                            anim = data["animation"] if isinstance(data["animation"], dict) else {}
                            fw = anim.get("width", w)
                            fh = anim.get("height", fw)
                            if fw <= 0 or fh <= 0 or w % fw != 0 or h % fh != 0:
                                errors.append(
                                    f"ANIM STRIP {png}: {w}x{h} not divisible by frame {fw}x{fh}"
                                )

                if (
                    n.startswith(args.models_prefix)
                    and "/models/" in n
                    and n.endswith(".json")
                    and isinstance(data, dict)
                    and "elements" in data
                ):
                    elems = data["elements"]
                    textures = data.get("textures", {}) if isinstance(data.get("textures"), dict) else {}
                    parent = data.get("parent", "")
                    check_tex_keys = (
                        bool(textures)
                        and not any(isinstance(v, str) and v.startswith("#") for v in textures.values())
                        and ((not parent) or parent in ("minecraft:block/block", "block/block"))
                    )

                    zf = find_zfighting(elems)
                    if zf:
                        errors.append(f"Z-FIGHT {n}: {len(zf)} pairs (e.g. {zf[0]})")

                    for idx, el in enumerate(elems):
                        if not isinstance(el, dict) or "from" not in el or "to" not in el:
                            errors.append(f"MALFORMED ELEMENT {n} el[{idx}]")
                            continue
                        fr, to = el["from"], el["to"]
                        if not isinstance(fr, list) or not isinstance(to, list) or len(fr) != 3 or len(to) != 3 or not all(is_number(c) for c in fr + to):
                            errors.append(f"BAD COORD {n} el[{idx}]: from={fr} to={to}")
                            continue
                        for axis_i in range(3):
                            if fr[axis_i] > to[axis_i]:
                                errors.append(f"INVERTED BOUNDS {n} el[{idx}] axis {axis_i}: {fr[axis_i]} > {to[axis_i]}")
                            if fr[axis_i] < -16 or to[axis_i] > 32:
                                errors.append(f"OOB [-16,32] {n} el[{idx}]: {fr}..{to}")

                        rot = el.get("rotation")
                        if rot is not None:
                            if not isinstance(rot, dict):
                                errors.append(f"BAD ROTATION OBJ {n} el[{idx}]: {rot}")
                            else:
                                if rot.get("angle") not in VALID_ELEM_ANGLES:
                                    errors.append(f"INVALID ROTATION {n} el[{idx}]: angle={rot.get('angle')}")
                                if rot.get("axis") not in VALID_AXES:
                                    errors.append(f"INVALID ROT AXIS {n} el[{idx}]: axis={rot.get('axis')}")
                                orig = rot.get("origin")
                                if not isinstance(orig, list) or len(orig) != 3:
                                    errors.append(f"INVALID ROT ORIGIN {n} el[{idx}]")

                        if not (isinstance(rot, dict) and rot.get("angle", 0) != 0):
                            bad_cf, invalid_cf = check_cullface(el)
                            if invalid_cf:
                                errors.append(f"INVALID CULLFACE {n} el[{idx}]: {invalid_cf}")
                            if bad_cf:
                                warnings.append(f"RECESSED CULLFACE {n} el[{idx}]: {bad_cf}")
                        else:
                            for f_k, f_v in (el.get("faces") or {}).items():
                                if isinstance(f_v, dict) and "cullface" in f_v:
                                    cf = f_v["cullface"]
                                    if cf is not None and (not isinstance(cf, str) or cf not in VALID_FACES):
                                        errors.append(f"INVALID CULLFACE {n} el[{idx}].{f_k}: {cf}")

                        x1, y1, z1 = fr
                        x2, y2, z2 = to
                        dims_map = {
                            "north": (abs(x2 - x1), abs(y2 - y1)),
                            "south": (abs(x2 - x1), abs(y2 - y1)),
                            "west": (abs(z2 - z1), abs(y2 - y1)),
                            "east": (abs(z2 - z1), abs(y2 - y1)),
                            "up": (abs(x2 - x1), abs(z2 - z1)),
                            "down": (abs(x2 - x1), abs(z2 - z1)),
                        }
                        faces_obj = el.get("faces", {})
                        if not isinstance(faces_obj, dict):
                            errors.append(f"BAD FACES OBJ {n} el[{idx}]")
                            continue
                        for f, fv in faces_obj.items():
                            if not isinstance(fv, dict):
                                errors.append(f"BAD FACE ENTRY {n} el[{idx}].{f}")
                                continue
                            if "uv" in fv:
                                uv = fv["uv"]
                                if (
                                    not isinstance(uv, list)
                                    or len(uv) != 4
                                    or not all(is_number(c) for c in uv)
                                    or any(c < 0 or c > 16 for c in uv)
                                ):
                                    errors.append(f"BAD UV {n} el[{idx}].{f}: {uv}")
                            elif f in dims_map:
                                dw, dh = dims_map[f]
                                if min(dw, dh) <= 2.0:
                                    narrow_auto_uv += 1
                            if "rotation" in fv and fv["rotation"] not in VALID_FACE_ROTS:
                                errors.append(f"BAD FACE ROT {n} el[{idx}].{f}: {fv['rotation']}")
                            tref = fv.get("texture", "")
                            if check_tex_keys and isinstance(tref, str) and tref.startswith("#"):
                                tkey = tref[1:]
                                if tkey not in textures:
                                    errors.append(f"UNRESOLVED TEX {n} el[{idx}].{f}: {tref}")

    print(
        f"Checked {args.zip_path}: {len(errors)} errors, {len(warnings)} warnings, "
        f"{narrow_auto_uv} narrow auto-UV faces (min<=2px) under {args.models_prefix}"
    )
    for e in errors[:25]:
        print("  ERROR:", e)
    for w in warnings[:25]:
        print("  WARN: ", w)
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
