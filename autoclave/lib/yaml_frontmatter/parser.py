#!/usr/bin/env python3
"""YAML 1.2 frontmatter block splitter and top-level mapping parser (stdlib only)."""

from __future__ import annotations

import re
import sys

sys.dont_write_bytecode = True

from .flow import _parse_flow_mapping, _validate_flow_sequence
from .scalars import (
    _YAML_BLOCK_HEADER_RE,
    _YAML_KEY_LINE_RE,
    _advance_yaml_flow_and_quote_state,
    _advance_yaml_flow_and_quote_state_ex,
    _advance_yaml_quote_state,
    _assemble_block_scalar,
    _extract_yaml_key_and_val,
    _is_flow_quote_start,
    _next_yaml_eol,
    _parse_yaml_double_quoted,
    _parse_yaml_single_quoted,
    _strip_yaml_scalar,
)

def _split_frontmatter_block(text: str) -> tuple[str | None, int, bool]:
    """Extract frontmatter block strictly on column-0 `---`/`...` delimiters.

    Returns (fm_text_or_none, fm_len, unclosed_flag).
    """
    pos = 1 if text.startswith("\ufeff") else 0
    nl, cur = _next_yaml_eol(text, pos)
    if nl == -1:
        return None, 0, False
    first_line = text[pos:nl]
    if not re.fullmatch(r"---[ \t]*", first_line):
        return None, 0, False

    fm_start = cur
    n = len(text)
    in_block_scalar = False
    in_block_indent = -1
    pending_key_indent = 0
    in_quote: str | None = None
    flow_depth = 0
    flow_can_quote = True
    flow_prev_closed_q = False
    seen_block_key = False
    pending_empty_val = False
    while cur < n:
        nxt_nl, end_pos = _next_yaml_eol(text, cur)
        line = text[cur:] if nxt_nl == -1 else text[cur:nxt_nl]

        if in_quote is not None:
            if flow_depth > 0:
                in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _advance_yaml_flow_and_quote_state_ex(
                    line, in_quote, flow_depth, 0, flow_can_quote, flow_prev_closed_q
                )
            else:
                in_quote = _advance_yaml_quote_state(line, in_quote, 0)
            cur = end_pos
            continue

        if in_block_scalar:
            blk_indent = len(line) - len(line.lstrip(" "))
            if line.strip() == "" or blk_indent > in_block_indent:
                cur = end_pos
                continue
            in_block_scalar = False
            in_block_indent = -1

        if flow_depth == 0 and re.fullmatch(r"(?:---|\.\.\.)[ \t]*", line):
            fm_body = text[fm_start:cur]
            if fm_body.endswith("\r\n"):
                fm_body = fm_body[:-2]
            elif fm_body.endswith(("\n", "\r")):
                fm_body = fm_body[:-1]
            return fm_body, end_pos, False

        if flow_depth > 0 or (not seen_block_key and line.lstrip().startswith("{")):
            in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _advance_yaml_flow_and_quote_state_ex(
                line, None, flow_depth, 0, flow_can_quote, flow_prev_closed_q
            )
            cur = end_pos
            continue

        if line.startswith(" "):
            ls = line.lstrip(" ")
            if not ls or ls.startswith("#"):
                cur = end_pos
                continue
            sub_v = ""
            next_pending = False
            sub_blk_ind = pending_key_indent
            if ls.startswith(("- ", "-\t")) or ls == "-":
                seq_cur = ls
                last_dash_pos = len(line) - len(ls)
                while seq_cur.startswith(("- ", "-\t")):
                    last_dash_pos = len(line) - len(seq_cur)
                    seq_cur = seq_cur[1:].lstrip(" \t")
                if seq_cur == "" or seq_cur == "-" or seq_cur.startswith("#"):
                    next_pending = True
                    pending_key_indent = (len(line) - len(seq_cur)) if seq_cur == "-" else last_dash_pos
                else:
                    sub_v = seq_cur
                    m_sub_seq = _YAML_KEY_LINE_RE.match(sub_v)
                    if m_sub_seq:
                        _, sub_v, _ = _extract_yaml_key_and_val(m_sub_seq)
                        sub_blk_ind = len(line) - len(seq_cur)
                    else:
                        sub_blk_ind = last_dash_pos
                    if sub_v == "" or sub_v.startswith("#"):
                        next_pending = True
                        pending_key_indent = sub_blk_ind
            else:
                m_sub = _YAML_KEY_LINE_RE.match(ls)
                if m_sub:
                    _, sub_v, _ = _extract_yaml_key_and_val(m_sub)
                    sub_blk_ind = len(line) - len(ls)
                    if sub_v == "" or sub_v.startswith("#"):
                        next_pending = True
                        pending_key_indent = sub_blk_ind
                elif pending_empty_val:
                    sub_v = ls
                    sub_blk_ind = pending_key_indent
            pending_empty_val = next_pending
            if _YAML_BLOCK_HEADER_RE.match(sub_v):
                in_block_scalar = True
                in_block_indent = sub_blk_ind
            elif sub_v.startswith(('"', "'")):
                in_quote = _advance_yaml_quote_state(sub_v, sub_v[0], 1)
            elif sub_v.startswith(("{", "[")):
                in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _advance_yaml_flow_and_quote_state_ex(
                    sub_v, None, 0, 0, True, False
                )
            cur = end_pos
            continue

        if not line.strip() or line.startswith("#"):
            cur = end_pos
            continue

        pending_empty_val = False
        if line == "-" or line.startswith(("- ", "-\t")):
            seq_cur0 = line
            last_dash0 = 0
            while seq_cur0.startswith(("- ", "-\t")):
                last_dash0 = len(line) - len(seq_cur0)
                seq_cur0 = seq_cur0[1:].lstrip(" \t")
            if seq_cur0 == "" or seq_cur0 == "-" or seq_cur0.startswith("#"):
                pending_empty_val = True
                pending_key_indent = (len(line) - len(seq_cur0)) if seq_cur0 == "-" else last_dash0
            else:
                sub_v0 = seq_cur0
                m_sub0 = _YAML_KEY_LINE_RE.match(sub_v0)
                if m_sub0:
                    _, sub_v0, _ = _extract_yaml_key_and_val(m_sub0)
                    blk_ind0 = len(line) - len(seq_cur0)
                else:
                    blk_ind0 = last_dash0
                if sub_v0 == "" or sub_v0.startswith("#"):
                    pending_empty_val = True
                    pending_key_indent = blk_ind0
                elif _YAML_BLOCK_HEADER_RE.match(sub_v0):
                    in_block_scalar = True
                    in_block_indent = blk_ind0
                elif sub_v0.startswith(('"', "'")):
                    in_quote = _advance_yaml_quote_state(sub_v0, sub_v0[0], 1)
                elif sub_v0.startswith(("{", "[")):
                    in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _advance_yaml_flow_and_quote_state_ex(
                        sub_v0, None, 0, 0, True, False
                    )
            cur = end_pos
            continue
        km = _YAML_KEY_LINE_RE.match(line)
        if km:
            seen_block_key = True
            _, vr, _ = _extract_yaml_key_and_val(km)
            if vr == "" or vr.startswith("#"):
                pending_empty_val = True
                pending_key_indent = 0
            elif _YAML_BLOCK_HEADER_RE.match(vr):
                in_block_scalar = True
                in_block_indent = 0
            elif vr.startswith(('"', "'")):
                in_quote = _advance_yaml_quote_state(vr, vr[0], 1)
            elif vr.startswith(("{", "[")):
                in_quote, flow_depth, flow_can_quote, flow_prev_closed_q = _advance_yaml_flow_and_quote_state_ex(
                    vr, None, 0, 0, True, False
                )

        cur = end_pos

    return None, 0, True


def parse_frontmatter_mapping(text: str) -> tuple[dict[str, str], int, list[str]]:
    """Hardened zero-dep YAML 1.2 string-first frontmatter parser.

    Returns (mapping, fm_len, errors).
    """
    fm, fm_len, unclosed = _split_frontmatter_block(text)
    if unclosed:
        return {}, 0, ["Unclosed YAML frontmatter (missing closing '---' or '...')"]
    if fm is None:
        return {}, 0, []

    errors: list[str] = []
    mapping: dict[str, str] = {}

    fm_stripped = fm.strip()
    if not fm_stripped:
        return {}, fm_len, []
    # Skip leading blank/comment lines when checking for a flow mapping `{...}`
    raw_fm_lines = re.split(r"\r\n|\n|\r", fm)
    first_content_lines = [
        ln for ln in raw_fm_lines
        if ln.strip() and not ln.lstrip(" ").startswith("#")
    ]
    if first_content_lines and first_content_lines[0].lstrip(" ").startswith("{"):
        flow_map, flow_errs = _parse_flow_mapping(fm_stripped)
        return flow_map, fm_len, flow_errs

    lines = raw_fm_lines
    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        lineno = i + 2  # line 1 is opening '---'
        if not line.strip() or line.lstrip(" ").startswith("#"):
            if line.startswith("\t"):
                errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {lineno})")
            i += 1
            continue
        if line.startswith("\t"):
            errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {lineno})")
            i += 1
            continue

        km = _YAML_KEY_LINE_RE.match(line)
        if not km:
            if line.startswith(" "):
                errors.append(f"Unexpected indented line outside scalar/mapping (line {lineno})")
            else:
                errors.append(f"Invalid YAML frontmatter line {lineno}: {line!r}")
            i += 1
            continue

        key, val_raw, key_err = _extract_yaml_key_and_val(km)
        if key_err:
            errors.append(f"Invalid quoted key (line {lineno}): {key_err}")
        if not key:
            errors.append(f"Empty key in frontmatter (line {lineno})")
            i += 1
            continue
        is_dup_key = key in mapping
        if is_dup_key:
            errors.append(f"Duplicate frontmatter key {key!r} (line {lineno})")

        if val_raw == "" or val_raw.startswith("#"):
            j_peek = i + 1
            while j_peek < n and (not lines[j_peek].strip() or lines[j_peek].lstrip(" ").startswith("#")):
                j_peek += 1
            if j_peek < n and lines[j_peek].startswith(" "):
                first_ls = lines[j_peek].lstrip(" ")
                is_nested_key = bool(_YAML_KEY_LINE_RE.match(first_ls))
                if not is_nested_key and first_ls.startswith(("{", "[")):
                    # Only treat a leading flow collection as a nested mapping key if `:` follows its matching outer closer outside quotes
                    fq_k: str | None = None
                    fd_k = 0
                    fk_prev_cq = False
                    fk_colon_after_cq = False
                    fk_i = 0
                    while fk_i < len(first_ls):
                        fc = first_ls[fk_i]
                        if fq_k == '"':
                            if fc == "\\" and fk_i + 1 < len(first_ls):
                                fk_i += 2
                                continue
                            if fc == '"':
                                fq_k = None
                                fk_prev_cq = True
                                fk_colon_after_cq = False
                        elif fq_k == "'":
                            if fc == "'" and fk_i + 1 < len(first_ls) and first_ls[fk_i + 1] == "'":
                                fk_i += 2
                                continue
                            if fc == "'":
                                fq_k = None
                                fk_prev_cq = True
                                fk_colon_after_cq = False
                        else:
                            if fc == "#" and (fk_i == 0 or first_ls[fk_i - 1] in (" ", "\t")):
                                break
                            if fc in ('"', "'"):
                                if (
                                    (_is_flow_quote_start(first_ls, fk_i) or (fk_i > 0 and first_ls[fk_i - 1] == ":" and fk_colon_after_cq))
                                    and not (fk_i > 0 and first_ls[fk_i - 1] == ":" and not fk_colon_after_cq)
                                ):
                                    fq_k = fc
                                    fk_i += 1
                                    continue
                                fk_prev_cq = False
                                fk_colon_after_cq = False
                            elif fc in ("{", "["):
                                fd_k += 1
                                fk_prev_cq = False
                                fk_colon_after_cq = False
                            elif fc in ("}", "]") and fd_k > 0:
                                fd_k -= 1
                                fk_prev_cq = False
                                fk_colon_after_cq = False
                                if fd_k == 0:
                                    is_nested_key = bool(re.match(r"^[ \t]*:(?:[ \t]|$)", first_ls[fk_i + 1 :]))
                                    break
                            elif fc == ":":
                                fk_colon_after_cq = fk_prev_cq
                                fk_prev_cq = False
                            elif fc not in (" ", "\t", "\r"):
                                fk_prev_cq = False
                                fk_colon_after_cq = False
                        fk_i += 1
                if not is_nested_key and (first_ls.startswith(('"', "'", "{", "[", "|", ">")) or _YAML_BLOCK_HEADER_RE.match(first_ls)):
                    val_raw = first_ls
                    i = j_peek

        bm = _YAML_BLOCK_HEADER_RE.match(val_raw)
        if not bm and val_raw.startswith(("|", ">")):
            errors.append(f"Invalid block scalar header {val_raw!r} for key {key!r} (line {lineno})")
            i += 1
            continue
        if bm:
            style = bm.group("style")
            chomp = bm.group("chomp1") or bm.group("chomp2") or ""
            ind_s = bm.group("indent1") or bm.group("indent2")
            explicit_indent = int(ind_s) if ind_s else None
            auto_indent: int | None = None
            block_lines: list[str] = []
            i += 1
            while i < n:
                nxt = lines[i]
                if nxt == "" or nxt.strip() == "":
                    block_lines.append("")
                    i += 1
                    continue
                if nxt.startswith("\t"):
                    errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {i + 2})")
                    block_lines.append(nxt.lstrip("\t"))
                    i += 1
                    continue
                if nxt.startswith(" "):
                    lead = len(nxt) - len(nxt.lstrip(" "))
                    if explicit_indent is not None:
                        if lead < explicit_indent:
                            errors.append(
                                f"Under-indented line in explicit block scalar for {key!r} (expected >= {explicit_indent} spaces, line {i + 2})"
                            )
                    else:
                        if auto_indent is None:
                            auto_indent = lead
                        elif lead < auto_indent:
                            errors.append(
                                f"Under-indented line in block scalar for {key!r} (expected >= {auto_indent} spaces, line {i + 2})"
                            )
                    block_lines.append(nxt)
                    i += 1
                    continue
                break
            if not is_dup_key:
                mapping[key] = _assemble_block_scalar(block_lines, style, chomp, explicit_indent)
            continue

        if val_raw.startswith('"') or val_raw.startswith("'"):
            qchar = val_raw[0]
            q_parts = [val_raw]
            parse_fn = _parse_yaml_double_quoted if qchar == '"' else _parse_yaml_single_quoted
            q_open = _advance_yaml_quote_state(val_raw, qchar, 1)
            i += 1
            while q_open is not None and i < n:
                nxt = lines[i]
                q_parts.append(nxt)
                q_open = _advance_yaml_quote_state(nxt, q_open, 0)
                i += 1
            parsed_val, qerr = parse_fn("\n".join(q_parts))
            if qerr:
                errors.append(f"Key {key!r} (line {lineno}): {qerr}")
            if not is_dup_key:
                mapping[key] = parsed_val
            continue

        if val_raw.startswith(("{", "[")):
            f_parts = [val_raw]
            fq, fd, f_can_q, f_prev_cq = _advance_yaml_flow_and_quote_state_ex(val_raw, None, 0, 0, True, False)
            i += 1
            while (fq is not None or fd > 0) and i < n:
                nxt = lines[i]
                f_parts.append(nxt)
                fq, fd, f_can_q, f_prev_cq = _advance_yaml_flow_and_quote_state_ex(nxt, fq, fd, 0, f_can_q, f_prev_cq)
                i += 1
            flow_text = "\n".join(f_parts).strip()
            if val_raw.startswith("{"):
                _, ferrs = _parse_flow_mapping(flow_text)
                for fe in ferrs:
                    errors.append(f"Key {key!r} (line {lineno}): {fe}")
            else:
                for fe in _validate_flow_sequence(flow_text):
                    errors.append(f"Key {key!r} (line {lineno}): {fe}")
            if not is_dup_key:
                # Strip any trailing `# comment` outside quotes/brackets
                clean_chars: list[str] = []
                cq: str | None = None
                cq_can_q = True
                cq_closed_q = False
                ci = 0
                while ci < len(flow_text):
                    cc = flow_text[ci]
                    if cq == '"':
                        clean_chars.append(cc)
                        if cc == "\\" and ci + 1 < len(flow_text):
                            clean_chars.append(flow_text[ci + 1])
                            ci += 2
                            continue
                        if cc == '"':
                            cq = None
                            cq_can_q = False
                            cq_closed_q = True
                    elif cq == "'":
                        clean_chars.append(cc)
                        if cc == "'" and ci + 1 < len(flow_text) and flow_text[ci + 1] == "'":
                            clean_chars.append("'")
                            ci += 2
                            continue
                        if cc == "'":
                            cq = None
                            cq_can_q = False
                            cq_closed_q = True
                    else:
                        if cc == "#" and (ci == 0 or flow_text[ci - 1] in (" ", "\t", "\n", "\r")):
                            nl_i = flow_text.find("\n", ci)
                            if nl_i == -1:
                                break
                            clean_chars.append("\n")
                            ci = nl_i + 1
                            continue
                        if cc in ('"', "'"):
                            if cq_can_q:
                                cq = cc
                            else:
                                cq_can_q = False
                            cq_closed_q = False
                        elif cc in ("{", "[", ","):
                            cq_can_q = True
                            cq_closed_q = False
                        elif cc == ":":
                            cq_can_q = (
                                cq_closed_q
                                or ci + 1 >= len(flow_text)
                                or flow_text[ci + 1] in (" ", "\t", "\n", "\r", ",", "}", "]")
                            )
                            cq_closed_q = False
                        elif cc not in (" ", "\t", "\n", "\r"):
                            cq_can_q = False
                            cq_closed_q = False
                        clean_chars.append(cc)
                    ci += 1
                mapping[key] = "".join(clean_chars).strip()
            continue

        if val_raw == "" or val_raw.startswith("#"):
            # Empty scalar (or inline comment after colon) with optional indented or indentless sequence items
            cont_lines: list[str] = []
            sub_q: str | None = None
            sub_flow_depth = 0
            sub_flow_can_q = True
            sub_flow_prev_cq = False
            sub_block_scalar = False
            sub_block_indent = -1
            sub_pending_indent = 0
            sub_pending = False
            i += 1
            while i < n:
                nxt = lines[i]
                if sub_q is not None or sub_flow_depth > 0:
                    cont_lines.append(nxt.strip())
                    if sub_flow_depth > 0:
                        sub_q, sub_flow_depth, sub_flow_can_q, sub_flow_prev_cq = _advance_yaml_flow_and_quote_state_ex(
                            nxt, sub_q, sub_flow_depth, 0, sub_flow_can_q, sub_flow_prev_cq
                        )
                    else:
                        sub_q = _advance_yaml_quote_state(nxt, sub_q, 0)
                    i += 1
                    continue
                if sub_block_scalar:
                    nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                    if nxt.strip() == "" or nxt_indent > sub_block_indent:
                        cont_lines.append(nxt.strip())
                        i += 1
                        continue
                    sub_block_scalar = False
                    sub_block_indent = -1
                if not nxt.strip():
                    cont_lines.append("")
                    i += 1
                    continue
                if nxt.startswith("\t"):
                    errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {i + 2})")
                    cont_lines.append(nxt.strip())
                    i += 1
                    continue
                if nxt.startswith(" ") or re.match(r"^-(?:[ \t]|$)", nxt):
                    if nxt.lstrip(" ").startswith("#"):
                        i += 1
                        continue
                    ls_n = nxt.lstrip(" ")
                    sub_v = ""
                    next_sub_pending = False
                    sub_blk_ind_n = sub_pending_indent
                    if ls_n.startswith(("- ", "-\t")) or ls_n == "-":
                        seq_cur_n = ls_n
                        last_dash_n = len(nxt) - len(ls_n)
                        while seq_cur_n.startswith(("- ", "-\t")):
                            last_dash_n = len(nxt) - len(seq_cur_n)
                            seq_cur_n = seq_cur_n[1:].lstrip(" \t")
                        if seq_cur_n == "" or seq_cur_n == "-" or seq_cur_n.startswith("#"):
                            next_sub_pending = True
                            sub_pending_indent = (len(nxt) - len(seq_cur_n)) if seq_cur_n == "-" else last_dash_n
                        else:
                            sub_v = seq_cur_n
                            m_sn_seq = _YAML_KEY_LINE_RE.match(sub_v)
                            if m_sn_seq:
                                _, sub_v, _ = _extract_yaml_key_and_val(m_sn_seq)
                                sub_blk_ind_n = len(nxt) - len(seq_cur_n)
                            else:
                                sub_blk_ind_n = last_dash_n
                            if sub_v == "" or sub_v.startswith("#"):
                                next_sub_pending = True
                                sub_pending_indent = sub_blk_ind_n
                    else:
                        m_sn = _YAML_KEY_LINE_RE.match(ls_n)
                        if m_sn:
                            _, sub_v, _ = _extract_yaml_key_and_val(m_sn)
                            sub_blk_ind_n = len(nxt) - len(ls_n)
                            if sub_v == "" or sub_v.startswith("#"):
                                next_sub_pending = True
                                sub_pending_indent = sub_blk_ind_n
                        elif sub_pending:
                            sub_v = ls_n
                            sub_blk_ind_n = sub_pending_indent
                    sub_pending = next_sub_pending
                    if _YAML_BLOCK_HEADER_RE.match(sub_v):
                        sub_block_scalar = True
                        sub_block_indent = sub_blk_ind_n
                    elif sub_v.startswith(('"', "'")):
                        sub_q = _advance_yaml_quote_state(sub_v, sub_v[0], 1)
                    elif sub_v.startswith(("{", "[")):
                        sub_q, sub_flow_depth, sub_flow_can_q, sub_flow_prev_cq = _advance_yaml_flow_and_quote_state_ex(
                            sub_v, None, 0, 0, True, False
                        )
                    cont_lines.append(nxt.strip())
                    i += 1
                    continue
                break
            while cont_lines and cont_lines[-1] == "":
                cont_lines.pop()
            if not is_dup_key:
                mapping[key] = " ".join(p for p in cont_lines if p)
            continue

        # Plain scalar (possibly multiline indented continuation; preserve blank lines as \n)
        plain_out: list[str] = [re.sub(r"[ \t]+#.*$", "", val_raw).strip()]
        i += 1
        while i < n:
            nxt = lines[i]
            if not nxt.strip():
                j = i
                blanks = 0
                while j < n and (not lines[j].strip() or lines[j].lstrip(" ").startswith("#")):
                    if not lines[j].strip():
                        blanks += 1
                    j += 1
                if j < n and lines[j].startswith(" ") and not lines[j].lstrip(" ").startswith("#"):
                    if blanks:
                        plain_out.append("\n" * blanks)
                    i = j
                    continue
                break
            if nxt.lstrip(" ").startswith("#"):
                i += 1
                continue
            if nxt.startswith("\t"):
                errors.append(f"Tab indentation is forbidden in YAML frontmatter (line {i + 2})")
                seg_txt = re.sub(r"[ \t]+#.*$", "", nxt.strip()).strip()
                if seg_txt:
                    if plain_out and not plain_out[-1].endswith("\n"):
                        plain_out.append(" ")
                    plain_out.append(seg_txt)
                i += 1
                continue
            if nxt.startswith(" "):
                if nxt.lstrip(" ").startswith("#"):
                    i += 1
                    continue
                seg_txt = re.sub(r"[ \t]+#.*$", "", nxt.strip()).strip()
                if seg_txt:
                    if plain_out and not plain_out[-1].endswith("\n"):
                        plain_out.append(" ")
                    plain_out.append(seg_txt)
                i += 1
                continue
            break
        if not is_dup_key:
            plain_val = "".join(plain_out)
            if ": " in plain_val or ":\t" in plain_val or ":\n" in plain_val or ":\r" in plain_val or plain_val.endswith(":"):
                errors.append(f"Key {key!r} (line {lineno}): Unquoted ':' in plain scalar value")
            mapping[key] = plain_val

    return mapping, fm_len, errors


def parse_frontmatter(text: str) -> tuple[str, str, int]:
    mapping, fm_len, _ = parse_frontmatter_mapping(text)
    return mapping.get("name", ""), mapping.get("description", ""), fm_len


# Public frontmatter-scanning helpers (used by skill-trigger-optimizer);
# `_`-prefixed names remain defined above for backwards compatibility with tests.
YAML_KEY_LINE_RE = _YAML_KEY_LINE_RE
extract_yaml_key_and_val = _extract_yaml_key_and_val
advance_yaml_quote_state = _advance_yaml_quote_state
advance_yaml_flow_and_quote_state = _advance_yaml_flow_and_quote_state
split_frontmatter_block = _split_frontmatter_block

