#!/usr/bin/env python3
"""NIKKE PC 啟動器植入事件（2026/10）唯讀自檢 —— Linux / Steam Deck（Proton / Wine）版。

用法：
    python3 scripts/nikke_check.py                    # 自動搜尋 Proton / Wine prefix
    python3 scripts/nikke_check.py --prefix ~/.wine   # 指定 prefix
    python3 scripts/nikke_check.py --game-path "/path/to/NIKKE"

只讀取、不刪除、不修改；只會在 reports/ 寫出報告。
退出碼：0 = 未發現已知 IOC、1 = 可疑、2 = 高度疑似感染
Windows 使用者請改用 Run-Check.cmd（PowerShell 版，功能較完整）。
"""
import argparse
import base64
import datetime as dt
import fnmatch
import hashlib
import json
import os
import re
import socket
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FINDINGS = []
COLORS = {"HIGH": "\033[31m", "MEDIUM": "\033[33m", "LOW": "\033[33m", "INFO": "\033[36m"}
RESET = "\033[0m" if sys.stdout.isatty() else ""
if not sys.stdout.isatty():
    COLORS = {k: "" for k in COLORS}


def add(sev, check, msg, evidence=""):
    FINDINGS.append({"severity": sev, "check": check, "message": msg, "evidence": str(evidence)})
    print(f"  {COLORS[sev]}[{sev}] {msg}{RESET}")
    if evidence:
        print(f"         {evidence}")


def section(title):
    print(f"\n== {title}")


def wpath(base, rel):
    """把 IOC 檔中的 Windows 相對路徑接到 base。"""
    return Path(base, *[p for p in rel.replace("\\", "/").split("/") if p])


def read_bytes(p, limit=64 * 1024 * 1024):
    try:
        with open(p, "rb") as f:
            return f.read(limit)
    except OSError:
        return None


def sha256(p):
    h = hashlib.sha256()
    try:
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def find_lines(data, pattern, maxn=3):
    if not data:
        return []
    text = data.decode("latin-1")
    out = []
    for line in text.splitlines():
        if pattern.lower() in line.lower():
            out.append(line.strip()[:200])
            if len(out) >= maxn:
                break
    return out


def chromium_host_hash(host):
    wire = b"".join(bytes([len(l)]) + l.lower().encode() for l in host.rstrip(".").split(".")) + b"\x00"
    return base64.b64encode(hashlib.sha256(wire).digest()).decode()


def discover_prefixes():
    home = Path.home()
    cands = []
    for steam in [home / ".steam/steam", home / ".local/share/Steam",
                  home / ".var/app/com.valvesoftware.Steam/.local/share/Steam"]:
        cands += sorted((steam / "steamapps/compatdata").glob("*/pfx"))
        # 其他 Steam library（SD 卡等）
        lib = steam / "steamapps/libraryfolders.vdf"
        if lib.exists():
            for m in re.finditer(r'"path"\s+"([^"]+)"', lib.read_text(errors="ignore")):
                cands += sorted(Path(m.group(1), "steamapps/compatdata").glob("*/pfx"))
    cands += [home / ".wine"]
    cands += sorted((home / "Games").glob("*")) if (home / "Games").is_dir() else []  # Lutris
    seen, out = set(), []
    for c in cands:
        if (c / "drive_c").is_dir() and c.resolve() not in seen:
            seen.add(c.resolve())
            out.append(c)
    return out


def find_game_dirs(search_roots, max_depth=4):
    found = []
    for root in search_roots:
        root = Path(root)
        if not root.is_dir():
            continue
        base_depth = len(root.parts)
        for dirpath, dirnames, _ in os.walk(root):
            d = Path(dirpath)
            if len(d.parts) - base_depth >= max_depth:
                dirnames[:] = []
            if (d / "Launcher" / "intl_service").is_dir() or (d / "Launcher" / "log" / "tinyget").is_dir():
                found.append(d)
                dirnames[:] = []
            # 略過大型系統目錄
            dirnames[:] = [n for n in dirnames if n.lower() not in ("windows", "programdata")]
    return found


def scan(args, ioc):
    hashes = {h["sha256"].lower(): h for h in ioc["hashes_sha256"]}
    gd = ioc["game_dir"]

    prefixes = [Path(p).expanduser() for p in args.prefix] if args.prefix else discover_prefixes()
    section("Wine / Proton prefix")
    for p in prefixes:
        print(f"  {p}")
    if not prefixes:
        add("INFO", "prefix", "找不到 Wine / Proton prefix，可用 --prefix 指定。")

    user_dirs = []
    for p in prefixes:
        user_dirs += [u for u in (p / "drive_c/users").glob("*") if (u / "AppData").is_dir()]

    section("尋找 NIKKE 安裝目錄")
    if args.game_path:
        game_dirs = [Path(g).expanduser() for g in args.game_path]
    else:
        game_dirs = find_game_dirs([p / "drive_c" for p in prefixes] + [Path.home() / "Games"])
    game_dirs = list(dict.fromkeys(game_dirs))
    for g in game_dirs:
        print(f"  找到：{g}")
    if not game_dirs:
        add("INFO", "遊戲目錄", "找不到 NIKKE 安裝目錄，可用 --game-path 指定。")

    section("啟動器日誌 Launcher/intl_service/*.log")
    for g in game_dirs:
        for log in sorted((g / "Launcher/intl_service").glob("*.log")):
            data = read_bytes(log)
            strong = False
            for ind in gd["debug_log_indicators"]:
                if ind["pattern"] == "k2f_chan" and strong:
                    continue
                lines = find_lines(data, ind["pattern"])
                if lines:
                    strong = strong or ind["severity"] == "HIGH"
                    add(ind["severity"], "debug.log", f'{ind["desc"]}：{log.name}', " | ".join(lines))

    section("下載器目錄 Launcher/log/tinyget")
    magic = bytes.fromhex(gd["agent_magic_hex"])
    official = ioc.get("official_manual_check")
    official_log = re.compile(official["tinyget_log_name_regex"], re.IGNORECASE) if official else None
    for g in game_dirs:
        tg = wpath(g, gd["tinyget_dir"])
        for f in (p for p in tg.rglob("*") if p.is_file()):
            try:
                size = f.stat().st_size
            except OSError:
                continue
            if (official_log and f.parent == tg and official_log.fullmatch(f.name)
                    and size == official["tinyget_log_bytes"]):
                add("MEDIUM", "tinyget", "符合官方公告的下載日誌檔名與大小；僅憑此項不能確認感染", f)
            head = read_bytes(f, 4) or b""
            if head == magic:
                add("HIGH", "tinyget", f'發現 LuaJIT 惡意代理程式檔（{gd["agent_magic_desc"]}）', f)
            h = sha256(f) if size < 64 * 1024 * 1024 else None
            if h in hashes:
                add(hashes[h]["severity"], "tinyget", f'SHA-256 符合已知惡意檔：{hashes[h]["name"]}', f"{f} ({h})")
            if f.name.lower() == "k2f.lua":
                add("HIGH", "tinyget", "發現 k2f.lua（10/23 版代理程式檔名）", f)
            if f.suffix.lower() == ".log" and size < 64 * 1024 * 1024:
                lines = find_lines(read_bytes(f), gd["tinyget_payload_name"], 50)
                ok = [l for l in lines if "result=0" in l and re.search(r"total=[1-9]\d*", l)]
                if ok:
                    add("HIGH", "tinyget", f"insight.bundle 代理程式「下載成功」紀錄：{f.name}", ok[0])
                elif lines:
                    add("MEDIUM", "tinyget", f"有 insight.bundle 下載嘗試（未見成功紀錄）：{f.name}", lines[0])

    section("啟動器快取 AppData/Roaming/nikke_launcher*/tbs_cache")
    lp = ioc["launcher_profile"]
    dom_hashes = {chromium_host_hash(d): d for d in ioc["network"]["malicious_domains"]}
    for u in user_dirs:
        for prof in lp["appdata_profiles"]:
            cache = u / "AppData/Roaming" / prof / lp["cache_dir"]
            if not cache.is_dir():
                continue
            print(f"  檢查：{cache}")
            for k in lp["code_cache_keys"]:
                p = cache / "Code Cache/js" / k["name"]
                if p.exists():
                    add("MEDIUM", "tbs_cache", f'Code Cache 有惡意載入器快取鍵（{k["desc"]}）', p)
            for f in (cache / "Local Storage/leveldb").glob("*"):
                if f.suffix in (".log", ".ldb"):
                    data = read_bytes(f) or b""
                    for m in lp["leveldb_markers"]:
                        if m.lower().encode() in data.lower():
                            add("HIGH", "tbs_cache", f"Local Storage 有惡意代理程式狀態（{m}）", f)
            ts = cache / "TransportSecurity"
            if ts.exists():
                data = read_bytes(ts) or b""
                for d in ioc["network"]["malicious_domains"]:
                    if d.encode() in data.lower():
                        add("MEDIUM", "tbs_cache", f"TransportSecurity 有惡意網域：{d}", ts)
                for hh, d in dom_hashes.items():
                    if hh.encode() in data:
                        add("MEDIUM", "tbs_cache", f"TransportSecurity 有惡意網域（雜湊形式）：{d}", ts)
            budget, used, hits = lp["cache_scan_max_mb"] * 1024 * 1024, 0, 0
            files = sorted((p for p in cache.rglob("*") if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)
            for f in files:
                size = f.stat().st_size
                if size > 32 * 1024 * 1024:
                    continue
                if used + size > budget:
                    print(f'  （快取掃描已達 {lp["cache_scan_max_mb"]} MB 上限，其餘略過）')
                    break
                used += size
                data = read_bytes(f) or b""
                h = hashlib.sha256(data).hexdigest()
                if h in hashes:
                    add(hashes[h]["severity"], "tbs_cache", f'SHA-256 符合已知惡意檔：{hashes[h]["name"]}', f)
                if hits < 5 and f.name != "TransportSecurity":
                    for m in lp["cache_text_markers"]:
                        if m.lower().encode() in data.lower():
                            hits += 1
                            add("MEDIUM", "tbs_cache", f"快取檔含惡意網域字串「{m}」（曾載入惡意 loader）", f)

    section("暫存檔 k2f-*")
    temp_dirs = [u / "AppData/Local/Temp" for u in user_dirs]
    for p in prefixes:
        temp_dirs.append(p / "drive_c/windows/temp")
    for t in temp_dirs:
        if not t.is_dir():
            continue
        for f in t.iterdir():
            if any(fnmatch.fnmatch(f.name, pat) for pat in ioc["temp_patterns"]):
                add("HIGH", "TEMP", "發現惡意代理程式暫存檔（竊取憑證 / 截圖）", f)

    section("持久化：COM 劫持（user.reg）/ Chrome 惡意 DLL")
    per = ioc["persistence"]
    clsid = per["hkcu_clsid"].lower()
    for p in prefixes:
        reg = read_bytes(p / "user.reg")
        if reg and ("clsid\\\\" + clsid).encode() in reg.lower():
            lines = find_lines(reg, per["hkcu_clsid"], 2)
            add("HIGH", "Registry", f'user.reg 有 HKCU COM CLSID 劫持：{per["hkcu_clsid"]}', f'{p / "user.reg"}  {" | ".join(lines)}')
    sub_re = re.compile(per["chrome_dll_subdir_regex"])
    for u in user_dirs:
        root = wpath(u / "AppData/Local", per["chrome_dll_parent"])
        if not root.is_dir():
            continue
        for d in root.iterdir():
            if d.is_dir() and sub_re.match(d.name):
                dll = d / per["chrome_dll_name"]
                if dll.exists():
                    add("HIGH", "ChromeDLL", "發現惡意持久化 DLL（64 位十六進位資料夾內）", dll)
                else:
                    add("MEDIUM", "ChromeDLL", "PlatformExperienceHelper 下有 64 位十六進位資料夾（DLL 不在）", d)

    section("網路連線（本機 /proc/net）")
    bad = set(ioc["network"]["malicious_ips"])
    for proc_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = Path(proc_file).read_text().splitlines()[1:]
        except OSError:
            continue
        for row in rows:
            rem = row.split()[2]
            hexip, port = rem.split(":")
            try:
                if len(hexip) == 8:
                    ip = socket.inet_ntoa(struct.pack("<I", int(hexip, 16)))
                else:
                    raw = bytes.fromhex(hexip)
                    raw = b"".join(raw[i:i + 4][::-1] for i in range(0, 16, 4))
                    ip = socket.inet_ntop(socket.AF_INET6, raw)
                    if ip.startswith("::ffff:"):
                        ip = ip[7:]
            except (ValueError, OSError):
                continue
            if ip in bad:
                add("HIGH", "Network", f"與惡意 IP 有連線：{ip}:{int(port, 16)}", row.strip())
    try:
        hosts = Path("/etc/hosts").read_text(errors="ignore")
        if "insightjs" in hosts:
            add("INFO", "hosts", "/etc/hosts 已封鎖 insightjs 網域（正常防護）")
    except OSError:
        pass
    return game_dirs


def main():
    ap = argparse.ArgumentParser(description="NIKKE PC 啟動器植入事件 唯讀自檢（Linux / Proton）")
    ap.add_argument("--prefix", action="append", help="Wine / Proton prefix（含 drive_c 的目錄），可重複")
    ap.add_argument("--game-path", action="append", help="NIKKE 安裝目錄，可重複")
    ap.add_argument("--ioc", default=str(ROOT / "ioc/iocs.json"))
    ap.add_argument("--out-dir", default=str(ROOT / "reports"))
    args = ap.parse_args()

    try:
        ioc = json.loads(Path(args.ioc).read_text(encoding="utf-8-sig"))
        if not isinstance(ioc, dict) or "game_dir" not in ioc:
            raise ValueError("缺少 game_dir 設定")
    except (OSError, ValueError) as e:
        print(f"[錯誤] 無法讀取 IOC 設定檔 {args.ioc}：{e}")
        return 3

    print("=" * 60)
    print(" NIKKE PC 啟動器植入事件 自檢掃描（唯讀，Linux / Proton 版）")
    print(f' IOC 版本：{ioc["meta"]["ioc_version"]}（{ioc["meta"]["status"]}）')
    print("=" * 60)
    game_dirs = scan(args, ioc)

    high = sum(f["severity"] == "HIGH" for f in FINDINGS)
    med = sum(f["severity"] == "MEDIUM" for f in FINDINGS)
    if high:
        verdict, code = "高度疑似感染", 2
        advice = ["1. 立即關閉 NIKKE 啟動器並暫停使用。",
                  "2. 用另一台乾淨裝置更改密碼：加密貨幣錢包（新助記詞）> Email > 遊戲帳號 > 瀏覽器密碼。",
                  "3. 本程式不會清除檔案。請先核對官方指引：https://nikke.hotcool.tw/News_detail-241",
                  "4. Wine 預設 Z: 磁碟對應整個 Linux 檔案系統，代理程式可能讀到家目錄，建議一併更換 SSH 金鑰與雲端憑證。"]
    elif med:
        verdict, code = "可疑：找到需進一步確認的指標", 1
        advice = ["1. 未見代理程式執行證據，仍建議更改重要密碼。",
                  "2. 請核對官方手動檢查指引；不要僅憑此結果刪除檔案。"]
    else:
        if not game_dirs or not any((g / "Launcher").is_dir() for g in game_dirs):
            verdict, code = "掃描不完整：未找到可檢查的啟動器目錄", 3
        else:
            verdict, code = "未發現已知 IOC", 0
        advice = ["1. 只代表沒找到目前公開的指標，不保證 100% 安全。",
                  "2. 若曾使用受影響的啟動器，請參考官方安全檢查與帳號保護指引。"]

    print("\n" + "=" * 60)
    print(f" 結論：{verdict}（HIGH {high} / MEDIUM {med}）")
    print("=" * 60)
    for a in advice:
        print(" " + a)
    print("\n 待補 / 限制：")
    for p in ioc.get("pending", []):
        print(f"  - {p}")
    print("  - Linux 上無 Microsoft Defender 離線掃描；若同一台電腦有 Windows（雙系統），請在 Windows 執行 Run-Check.cmd。")

    out = Path(args.out_dir)
    try:
        out.mkdir(parents=True, exist_ok=True)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        rp = out / f"nikke-check-{stamp}.json"
        rp.write_text(json.dumps({
            "tool": "nikke_check.py", "ioc_version": ioc["meta"]["ioc_version"],
            "time": dt.datetime.now().astimezone().isoformat(), "host": socket.gethostname(),
            "game_dirs": [str(g) for g in game_dirs], "verdict": verdict,
            "high": high, "medium": med, "findings": FINDINGS, "advice": advice,
        }, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n 報告已儲存：{rp}")
    except OSError as e:
        print(f" [警告] 報告寫入失敗：{e}")
    return code


if __name__ == "__main__":
    sys.exit(main())
