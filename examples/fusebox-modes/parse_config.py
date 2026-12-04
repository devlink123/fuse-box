#!/usr/bin/env python3
"""Load the subset of YAML used by fusebox-modes.yaml (stdlib only).

Prints shell-evaluable assignments. Never prints token file contents.
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def _parse_scalar(raw: str):
    s = raw.strip()
    if s == "" or s == "~" or s.lower() == "null":
        return ""
    if s.lower() == "true":
        return True
    if s.lower() == "false":
        return False
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    return s


def load_simple_yaml(text: str):
    """Indent-based YAML subset: mappings, lists, scalars, comments."""
    lines = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.strip() == "" or line.lstrip().startswith("#"):
            continue
        if "\t" in line:
            raise ValueError(f"line {lineno}: tabs not allowed")
        # strip inline comments only when preceded by space (avoid URLs)
        cut = line
        in_q = None
        out = []
        i = 0
        while i < len(cut):
            ch = cut[i]
            if in_q:
                out.append(ch)
                if ch == in_q and cut[i - 1 : i] != "\\":
                    in_q = None
            else:
                if ch in "\"'":
                    in_q = ch
                    out.append(ch)
                elif ch == "#" and (i == 0 or cut[i - 1].isspace()):
                    break
                else:
                    out.append(ch)
            i += 1
        stripped = "".join(out).rstrip()
        if stripped == "":
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        lines.append((lineno, indent, stripped.lstrip(" ")))

    def parse_block(idx, indent):
        mapping = {}
        sequence = None
        while idx < len(lines):
            lineno, ind, content = lines[idx]
            if ind < indent:
                break
            if ind > indent:
                raise ValueError(f"line {lineno}: unexpected indent")
            if content.startswith("- "):
                if mapping:
                    raise ValueError(f"line {lineno}: mixed map/list")
                if sequence is None:
                    sequence = []
                item_raw = content[2:].strip()
                idx += 1
                if item_raw == "" or item_raw.endswith(":"):
                    # nested empty or "key:" after dash is not used
                    child, idx = parse_block(idx, indent + 2)
                    sequence.append(child)
                elif ":" in item_raw and not item_raw.startswith(("http://", "https://")):
                    # single-line or start of nested map under list item
                    key, rest = item_raw.split(":", 1)
                    key = key.strip()
                    rest = rest.strip()
                    node = {}
                    if rest == "":
                        child, idx = parse_block(idx, indent + 2)
                        node[key] = child
                    else:
                        node[key] = _parse_scalar(rest)
                        # possible following nested keys at indent+2
                        child, idx = parse_block(idx, indent + 2)
                        if isinstance(child, dict):
                            node.update(child)
                        elif child not in ("", None, []):
                            raise ValueError(f"line {lineno}: unexpected list under map item")
                    sequence.append(node)
                else:
                    sequence.append(_parse_scalar(item_raw))
            else:
                if sequence is not None:
                    raise ValueError(f"line {lineno}: mixed list/map")
                if ":" not in content:
                    raise ValueError(f"line {lineno}: expected key:")
                key, rest = content.split(":", 1)
                key = key.strip()
                rest = rest.strip()
                idx += 1
                if rest == "" or rest == "[]":
                    if rest == "[]":
                        mapping[key] = []
                    else:
                        if idx < len(lines) and lines[idx][1] > indent:
                            child, idx = parse_block(idx, lines[idx][1])
                            mapping[key] = child
                        else:
                            mapping[key] = ""
                else:
                    mapping[key] = _parse_scalar(rest)
        if sequence is not None:
            return sequence, idx
        return mapping, idx

    root, idx = parse_block(0, 0)
    if idx != len(lines):
        raise ValueError("unconsumed YAML")
    if not isinstance(root, dict):
        raise ValueError("root must be a mapping")
    return root


def sh_quote(s: str) -> str:
    return "'" + str(s).replace("'", "'\"'\"'") + "'"


def collect_hosts(cfg) -> list[str]:
    hosts = []
    seen = set()
    for prov in cfg.get("providers") or []:
        if not isinstance(prov, dict):
            continue
        for h in prov.get("hosts") or []:
            h = str(h).strip().lower()
            if not h:
                continue
            if "/" in h or ":" in h or " " in h:
                raise ValueError(f"host must be a hostname only, got {h!r}")
            if h not in seen:
                seen.add(h)
                hosts.append(h)
    return hosts


def collect_forwards(cfg) -> list[str]:
    out = []
    for item in cfg.get("forwards") or []:
        s = str(item).strip()
        if not s:
            continue
        # PORT or LOCAL:REMOTE, digits and one optional colon
        if not all(p.isdigit() and p for p in s.split(":")) or s.count(":") > 1:
            raise ValueError(f"invalid forward {s!r} (want PORT or LOCAL:REMOTE)")
        out.append(s)
    return out


def boolish(v, default=False) -> bool:
    if v in ("", None):
        return default
    if isinstance(v, bool):
        return v
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("config")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()
    text = open(args.config, encoding="utf-8").read()
    cfg = load_simple_yaml(text)
    paths = cfg.get("paths") or {}
    if not isinstance(paths, dict):
        raise SystemExit("paths must be a mapping")
    data = {
        "paths": {k: "" if v is None else str(v) for k, v in paths.items()},
        "ai_proxy_upstream": "" if cfg.get("ai_proxy_upstream") in (None, False) else str(cfg.get("ai_proxy_upstream") or ""),
        "keep_state_dir": boolish(cfg.get("keep_state_dir"), True),
        "inject_agent_guide": boolish(cfg.get("inject_agent_guide"), True),
        "phase": str(cfg.get("phase") or "task"),
        "allow_hosts": collect_hosts(cfg),
        "forwards": collect_forwards(cfg),
        "providers": [
            {
                "name": str(p.get("name") or ""),
                "hosts": [str(h) for h in (p.get("hosts") or [])],
            }
            for p in (cfg.get("providers") or [])
            if isinstance(p, dict)
        ],
    }
    if args.json:
        json.dump(data, sys.stdout, ensure_ascii=False, indent=2)
        sys.stdout.write("\n")
        return 0
    def emit(k, v):
        if isinstance(v, bool):
            print(f"{k}={1 if v else 0}")
        else:
            print(f"{k}={sh_quote(v)}")

    p = data["paths"]
    emit("CFG_BINS", p.get("bins", ""))
    emit("CFG_SANDBOX", p.get("sandbox", ""))
    emit("CFG_AGENT", p.get("agent", ""))
    emit("CFG_PROXY_BASH", p.get("proxy_bash", ""))
    emit("CFG_SOCKET", p.get("socket", ""))
    emit("CFG_IMAGE", p.get("image", ""))
    emit("CFG_WORKSPACE", p.get("workspace", ""))
    emit("CFG_STATE_DIR", p.get("state_dir", ""))
    emit("CFG_LOG_DIR", p.get("log_dir", ""))
    emit("CFG_TOKEN_FILE", p.get("token_file", ""))
    emit("CFG_CLAUDE_DIR", p.get("claude_dir", ""))
    emit("CFG_SERVER", p.get("server", ""))
    emit("CFG_AGENT_LISTEN", p.get("agent_listen", ""))
    emit("CFG_AI_PROXY_UPSTREAM", data["ai_proxy_upstream"])
    emit("CFG_KEEP_STATE_DIR", data["keep_state_dir"])
    emit("CFG_INJECT_AGENT_GUIDE", data["inject_agent_guide"])
    emit("CFG_PHASE", data["phase"])
    print("CFG_ALLOW_HOSTS=(" + " ".join(sh_quote(h) for h in data["allow_hosts"]) + ")")
    print("CFG_FORWARDS=(" + " ".join(sh_quote(f) for f in data["forwards"]) + ")")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as e:
        print(f"parse_config.py: {e}", file=sys.stderr)
        raise SystemExit(2)
