import json
import os
import re
import sys
import zipfile


VALID_PAGE_TYPES_1_12 = {
    "text", "crafting", "smelting", "image", "spotlight",
    "empty", "multiblock", "link", "relations", "entity", "quest",
}

DEFAULT_MACROS_1_12 = [
    ("$(list", "$(li"),
    ("/$", "$()"),
    ("<br>", "$(br)"),
    ("$(item)", "$(#b0b)"),
    ("$(thing)", "$(#490)"),
]

MOD_ANN_MARKER = "Lnet/minecraftforge/fml/common/Mod;"


def walk_ext(root_dir: str, ext: str):
    out = []
    if not os.path.isdir(root_dir):
        return out
    ext_lower = ext.lower()
    for dirpath, _, filenames in os.walk(root_dir):
        for fn in filenames:
            if fn.lower().endswith(ext_lower):
                out.append(os.path.join(dirpath, fn))
    out.sort()
    return out


def list_active_mod_jars(mods_dir: str):
    jars = []
    if not os.path.isdir(mods_dir):
        return jars
    for fn in sorted(os.listdir(mods_dir)):
        fp = os.path.join(mods_dir, fn)
        if os.path.isfile(fp) and fn.lower().endswith(".jar"):
            jars.append(fp)
    sub = os.path.join(mods_dir, "1.12.2")
    if os.path.isdir(sub):
        for fn in sorted(os.listdir(sub)):
            fp = os.path.join(sub, fn)
            if os.path.isfile(fp) and fn.lower().endswith(".jar"):
                jars.append(fp)
    return jars


def strip_zs_comments(text: str) -> str:
    def repl(m: re.Match) -> str:
        v = m.group(0)
        if v[0] in ('"', "'"):
            return v
        return re.sub(r"[^\r\n]", " ", v)

    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\r\n]*|/\*[\s\S]*?\*/|#[^\r\n]*', repl, text)


def mask_zs_strings(clean: str) -> str:
    def repl(m: re.Match) -> str:
        v = m.group(0)
        if len(v) <= 2:
            return v
        return v[0] + re.sub(r"[^\r\n]", " ", v[1:-1]) + v[-1]

    return re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', repl, clean)


def expand_macros(text: str, custom_macros: dict) -> str:
    out = text
    for _ in range(3):
        prev = out
        if custom_macros:
            for k, v in custom_macros.items():
                if isinstance(k, str) and isinstance(v, str) and k:
                    out = out.replace(k, v)
        for k, v in DEFAULT_MACROS_1_12:
            out = out.replace(k, v)
        if out == prev:
            break
    return out


def check_text_macros(text: str, label: str, book_id: str, lang: str, entries_by_loc: dict,
                      ptype: str, check_budget: bool, custom_macros: dict):
    issues = 0
    warnings = 0
    expanded = expand_macros(text, custom_macros)
    if re.search(r"\$\(\)[.,:;!?)\]]", expanded):
        print(f"OVERLAP RISK: {label}")
        issues += 1
    if check_budget:
        plain = re.sub(r"\$\([^)]*\)", "", expanded)
        if ptype == "text":
            if len(plain) > 380:
                print(f"LONG PAGE ({len(plain)} chars): {label}")
                issues += 1
            bullets = len(re.findall(r"\$\(li\d?\)", expanded))
            if bullets > 6:
                print(f"TOO MANY BULLETS ({bullets}): {label}")
                issues += 1
        elif len(plain) > 220:
            print(f"WARN (long {ptype} caption, {len(plain)} chars): {label}")
            warnings += 1

    # Links $(l:...) ... $(/l)
    if "$(l:)" in expanded:
        print(f"EMPTY LINK TAG: {label}")
        issues += 1
    link_opens = len(re.findall(r"\$\(l:[^)]*\)", expanded))
    link_closes = len(re.findall(r"\$\(/l\)", expanded))
    if link_opens != link_closes:
        print(f"UNBALANCED LINK TAG ({link_opens} opens vs {link_closes} closes): {label}")
        issues += 1

    # Tooltips $(t:...) / $(tooltip:...) ... $(/t)
    tip_opens = len(re.findall(r"\$\((?:t|tooltip):[^)]*\)", expanded))
    tip_closes = len(re.findall(r"\$\(/t\)", expanded))
    if tip_opens != tip_closes:
        print(f"UNBALANCED TOOLTIP TAG ({tip_opens} opens vs {tip_closes} closes): {label}")
        issues += 1

    # Reject macros that do not exist in Patchouli 1.0-20 (1.12.2)
    invalid_macros = re.findall(r"\$\((?:n|c:[^)]*)\)", expanded)
    if invalid_macros:
        print(f"INVALID 1.12.2 MACRO ({', '.join(invalid_macros)}): {label}")
        issues += 1

    # Formatting tags (note $(l) is bold and $(nocolor) sets color '0', so both count as opens)
    opens = len(re.findall(
        r"\$\((?!l:|/l\)|t:|tooltip:|/t\)|(?:br|br2|2br)\)|p\)|li\d?\)|reset\)|clear\)|playername\)|k:|\))[^)]+\)",
        expanded,
    ))
    closes = len(re.findall(r"\$\((?:reset|clear)?\)", expanded))
    if closes > opens or (opens > 0 and closes == 0):
        print(f"UNBALANCED FORMAT TAG ({opens} opens vs {closes} closes): {label}")
        issues += 1
    elif opens > closes:
        print(f"WARN (nested tags reset by single $()): {label} ({opens} opens vs {closes} closes)")
        warnings += 1

    if entries_by_loc is not None:
        loc_entries = entries_by_loc.get((book_id, lang), set())
        en_entries = entries_by_loc.get((book_id, "en_us"), set()) if lang != "en_us" else set()
        for m in re.finditer(r"\$\(l:([^)#]+)", expanded):
            tgt = m.group(1)
            if re.match(r"^https?:", tgt):
                continue
            if tgt not in loc_entries and tgt not in en_entries:
                print(f"BROKEN LINK: {label} -> {tgt}")
                issues += 1
    return issues, warnings


def extract_stack_modid(spec):
    if not spec or not isinstance(spec, str):
        return None
    s = spec.strip()
    if s.endswith(".png"):
        return None
    s = re.split(r"[{#]", s, maxsplit=1)[0].strip()
    if ":" not in s:
        return None
    return s.split(":", 1)[0]


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] in ("-h", "--help", "/?"):
        print("Usage: python check_patchouli.py [instance_or_minecraft_dir]")
        print("Validates 1.12.2 Patchouli JSON books, formatting macros, links, recipes, and page budgets.")
        return 0
    root = sys.argv[1] if len(sys.argv) > 1 else "."
    if os.path.isdir(os.path.join(root, ".minecraft", "patchouli_books")):
        mc_dir = os.path.join(root, ".minecraft")
    elif os.path.isdir(os.path.join(root, "patchouli_books")):
        mc_dir = root
    else:
        print(f"ERROR: patchouli_books not found under '{root}'", file=sys.stderr)
        return 1

    base = os.path.join(mc_dir, "patchouli_books")
    scripts_dir = os.path.join(mc_dir, "scripts")
    mods_dir = os.path.join(mc_dir, "mods")

    files = walk_ext(base, ".json")
    if not files:
        print(f"ERROR: No Patchouli JSON files found under {base}/", file=sys.stderr)
        return 1

    issues = 0
    warnings = 0

    ct_added = set()
    ct_removed = set()
    rx_add_pfx = re.compile(
        r'\b(?:recipes\.add(?:Hidden)?(?:Shaped|Shapeless)(?:Mirrored)?|ExtremeCrafting\.add(?:Shaped|Shapeless)\w*)\s*\(\s*(?:"([^"]*)"|\'([^\']*)\')'
    )
    rx_scheme_pfx = re.compile(r'\baddScheme\s*\(\s*(?:"([^"]*)"|\'([^\']*)\')')
    rx_rem_pfx = re.compile(r'\bremoveByRecipeName\s*\(\s*(?:"([^"]*)"|\'([^\']*)\')')
    rx_str_arg = re.compile(r'^\s*(?:"([^"]+)"|\'([^\']+)\')')

    for p in walk_ext(scripts_dir, ".zs"):
        try:
            with open(p, encoding="utf-8") as fh:
                raw_zs = fh.read()
        except UnicodeDecodeError as exc:
            print(f"INVALID UTF-8 IN SCRIPT: {p} -> {exc}")
            issues += 1
            continue
        clean = strip_zs_comments(raw_zs)
        masked = mask_zs_strings(clean)
        for m in rx_add_pfx.finditer(masked):
            paren = clean.find("(", m.start())
            sm = rx_str_arg.match(clean[paren + 1:])
            if sm:
                ct_added.add(sm.group(1) or sm.group(2))
        for m in rx_scheme_pfx.finditer(masked):
            paren = clean.find("(", m.start())
            sm = rx_str_arg.match(clean[paren + 1:])
            if sm:
                ct_added.add("fp_pa_scheme_" + (sm.group(1) or sm.group(2)))
        for m in rx_rem_pfx.finditer(masked):
            paren = clean.find("(", m.start())
            sm = rx_str_arg.match(clean[paren + 1:])
            if sm:
                rname = sm.group(1) or sm.group(2)
                if rname.startswith("crafttweaker:"):
                    rname = rname.split(":", 1)[1]
                ct_removed.add(rname)

    jar_recipes = set()
    installed_modids = {"minecraft", "forge", "fml"}
    rx_jar_rec = re.compile(r"^assets/([^/]+)/recipes/(.+)\.json$")
    rx_modid = re.compile(r'"modid"\s*:\s*"([^"]+)"')
    for jp in list_active_mod_jars(mods_dir):
        try:
            with zipfile.ZipFile(jp, "r") as zf:
                names = set(zf.namelist())
                for name in names:
                    m_rec = rx_jar_rec.match(name)
                    if m_rec:
                        jar_recipes.add(f"{m_rec.group(1)}:{m_rec.group(2)}")
                if "mcmod.info" in names:
                    info = zf.read("mcmod.info").decode("utf-8", errors="ignore")
                    for mid in rx_modid.findall(info):
                        installed_modids.add(mid.lower())
                if "META-INF/fml_cache_annotation.json" in names:
                    raw_cache = zf.read("META-INF/fml_cache_annotation.json").decode("utf-8", errors="ignore")
                    if MOD_ANN_MARKER in raw_cache:
                        try:
                            cache_data = json.loads(raw_cache)
                            for cls_obj in cache_data.values():
                                if not isinstance(cls_obj, dict):
                                    continue
                                for ann in cls_obj.get("annotations", ()):
                                    if isinstance(ann, dict) and ann.get("name") == MOD_ANN_MARKER:
                                        vals = ann.get("values")
                                        if isinstance(vals, dict):
                                            mid_obj = vals.get("modid")
                                            if isinstance(mid_obj, dict) and isinstance(mid_obj.get("value"), str):
                                                installed_modids.add(mid_obj["value"].lower())
                        except json.JSONDecodeError:
                            pass
        except Exception as exc:
            print(f"WARN (unreadable jar): {jp} -> {exc}")
            warnings += 1

    CODE_REGISTERED_RECIPES = {"akashictome:tome"}

    entries_by_loc, cats_by_loc, templates_by_loc = {}, {}, {}
    book_files = []
    content_files = []
    for p in files:
        rel = os.path.relpath(p, base).split(os.sep)
        if len(rel) == 2 and rel[1] == "book.json":
            book_files.append((p, rel[0]))
            continue
        if len(rel) < 4:
            continue
        loc = (rel[0], rel[1])
        kind = rel[2]
        slug = "/".join(rel[3:])[:-5].replace("\\", "/")
        if kind == "entries":
            entries_by_loc.setdefault(loc, set()).add(slug)
        elif kind == "categories":
            cats_by_loc.setdefault(loc, set()).add(slug)
        elif kind == "templates":
            templates_by_loc.setdefault(loc, set()).add(slug)
            continue
        content_files.append((p, loc, kind, rel))

    def load_json(path: str):
        nonlocal issues
        with open(path, "rb") as fh:
            raw = fh.read()
        if raw.startswith(b"\xef\xbb\xbf"):
            print(f"BOM: {path}")
            issues += 1
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            print(f"INVALID UTF-8: {path} -> {exc}")
            issues += 1
            return None
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            print(f"INVALID JSON: {path} -> {exc}")
            issues += 1
            return None

    book_macros = {}
    for p, book_id in book_files:
        d = load_json(p)
        if not isinstance(d, dict):
            continue
        cm = d.get("macros") if isinstance(d.get("macros"), dict) else {}
        book_macros[book_id] = cm
        bname = d.get("name")
        if not isinstance(bname, str) or not bname.strip():
            print(f"BOOK MISSING/INVALID NAME: {p}")
            issues += 1
        ver = d.get("version")
        if ver is not None and (isinstance(ver, bool) or not isinstance(ver, (int, str)) or str(ver).strip() == ""):
            print(f"BOOK INVALID VERSION: {p} -> {ver!r}")
            issues += 1
        lt = d.get("landing_text")
        if lt is not None and not isinstance(lt, str):
            print(f"BOOK INVALID landing_text TYPE: {p}")
            issues += 1
        elif isinstance(lt, str) and lt:
            iss, wrn = check_text_macros(lt, f"{p} landing_text", book_id, "en_us", entries_by_loc, "text", False, cm)
            issues += iss
            warnings += wrn

    for p, loc, kind, _ in content_files:
        book_id, lang = loc
        cm = book_macros.get(book_id, {})
        d = load_json(p)
        if not isinstance(d, dict):
            continue
        if kind == "categories":
            cname = d.get("name")
            if not isinstance(cname, str):
                print(f"CATEGORY INVALID/MISSING NAME: {p}")
                issues += 1
            elif len(cname) > 22:
                print(f"LONG CATEGORY ({len(cname)} chars): {p} -> {cname}")
                issues += 1
            desc = d.get("description")
            if desc is not None and not isinstance(desc, str):
                print(f"CATEGORY INVALID description TYPE: {p}")
                issues += 1
            elif isinstance(desc, str) and desc:
                iss, wrn = check_text_macros(desc, f"{p} description", book_id, lang, entries_by_loc, "text", False, cm)
                issues += iss
                warnings += wrn
        if kind == "entries":
            ename = d.get("name")
            if not isinstance(ename, str) or not ename.strip():
                print(f"ENTRY MISSING/INVALID NAME: {p}")
                issues += 1
            eicon = d.get("icon")
            if not isinstance(eicon, str) or not eicon.strip():
                print(f"ENTRY MISSING/INVALID ICON: {p}")
                issues += 1
            if "category" not in d:
                print(f"ENTRY MISSING CATEGORY: {p}")
                issues += 1
            else:
                cat = d["category"]
                if not isinstance(cat, str) or not cat.strip():
                    print(f"INVALID CATEGORY TYPE: {p} -> {cat!r}")
                    issues += 1
                else:
                    cat_slug = cat.split(":", 1)[1] if cat.startswith("patchouli:") else cat
                    loc_cats = cats_by_loc.get(loc, set())
                    en_cats = cats_by_loc.get((book_id, "en_us"), set()) if lang != "en_us" else set()
                    if cat_slug not in loc_cats and cat_slug not in en_cats and cat not in loc_cats and cat not in en_cats:
                        print(f"MISSING CATEGORY: {p} -> {cat}")
                        issues += 1
            pages = d.get("pages")
            if not isinstance(pages, list):
                print(f"MISSING/INVALID pages ARRAY (NPE in Patchouli 1.0-20 BookEntry.build): {p}")
                issues += 1
                pages = []
        else:
            pages = []

        icon_mod = extract_stack_modid(d.get("icon"))
        if icon_mod and icon_mod.lower() not in installed_modids:
            print(f"MISSING ICON MOD: {p} -> {d.get('icon')}")
            issues += 1

        loc_tmpls = templates_by_loc.get(loc, set()) | (templates_by_loc.get((book_id, "en_us"), set()) if lang != "en_us" else set())

        for i, pg in enumerate(pages, 1):
            if not isinstance(pg, dict):
                print(f"INVALID PAGE (Patchouli 1.0-20 requires JSON object, not {type(pg).__name__}): {p} page {i}")
                issues += 1
                continue

            ptype = pg.get("type")
            if not isinstance(ptype, str) or not ptype.strip():
                print(f"MISSING/INVALID PAGE type (crashes Patchouli 1.0-20 LexiconPageAdapter): {p} page {i}")
                issues += 1
                continue
            if ptype.startswith("patchouli:"):
                print(f"PREFIXED PAGE type '{ptype}' (silently dropped in Patchouli 1.0-20; remove 'patchouli:'): {p} page {i}")
                issues += 1
                ptype = ptype.split(":", 1)[1]
            elif ptype not in VALID_PAGE_TYPES_1_12 and ptype not in loc_tmpls:
                print(f"WARN (unknown/template page type '{ptype}'): {p} page {i}")
                warnings += 1

            raw_t = pg.get("text")
            if raw_t is not None and not isinstance(raw_t, str):
                print(f"INVALID PAGE text TYPE: {p} page {i}")
                issues += 1
                t = ""
            else:
                t = raw_t or ""
            iss, wrn = check_text_macros(t, f"{p} page {i}", book_id, lang, entries_by_loc, ptype, True, cm)
            issues += iss
            warnings += wrn

            if ptype == "spotlight":
                item_mod = extract_stack_modid(pg.get("item"))
                if item_mod and item_mod.lower() not in installed_modids:
                    print(f"MISSING SPOTLIGHT MOD: {p} page {i} -> {pg.get('item')}")
                    issues += 1
            elif ptype == "crafting":
                for k in ("recipe", "recipe2"):
                    r = pg.get(k)
                    if r is None or r == "":
                        continue
                    if not isinstance(r, str):
                        print(f"INVALID RECIPE TYPE ({type(r).__name__}): {p} page {i} -> {k}={r!r}")
                        issues += 1
                        continue
                    if r.startswith("crafttweaker:"):
                        raw_name = r.split(":", 1)[1]
                        if raw_name not in ct_added:
                            print(f"MISSING CT RECIPE: {p} page {i} -> {r}")
                            issues += 1
                        elif raw_name in ct_removed:
                            print(f"WARN (CT recipe both added and removed; verify #priority): {p} page {i} -> {r}")
                            warnings += 1
                    elif ":" in r:
                        if r in ct_removed:
                            print(f"REMOVED RECIPE (via removeByRecipeName): {p} page {i} -> {r}")
                            issues += 1
                            continue
                        modid = r.split(":", 1)[0].lower()
                        if modid != "minecraft" and r not in CODE_REGISTERED_RECIPES:
                            if modid not in installed_modids:
                                print(f"MISSING MOD FOR RECIPE: {p} page {i} -> {r}")
                                issues += 1
                            elif r not in jar_recipes:
                                print(f"WARN (no jar JSON, verify code-registered): {p} page {i} -> {r}")
                                warnings += 1
            elif ptype == "smelting":
                for k in ("recipe", "recipe2"):
                    r = pg.get(k)
                    if r is None or r == "":
                        continue
                    if not isinstance(r, str):
                        print(f"INVALID SMELTING RECIPE TYPE ({type(r).__name__}): {p} page {i} -> {k}={r!r}")
                        issues += 1
                        continue
                    modid = r.split(":", 1)[0].lower() if ":" in r else ""
                    if not modid or modid not in installed_modids:
                        print(f"INVALID SMELTING INPUT: {p} page {i} -> {r}")
                        issues += 1

    checked_total = len(book_files) + len(content_files)
    print(f"Checked {checked_total} Patchouli JSON files ({len(book_files)} book.json, {issues} issues, {warnings} warnings).")
    return 1 if issues else 0


if __name__ == "__main__":
    sys.exit(main())
