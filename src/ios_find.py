# -*- coding: utf-8 -*-
"""iOS 备份定位：从五花八门的备份里找到微信朋友圈数据库。

支持的输入形态
--------------
  1. iTunes / Finder 备份目录（Manifest.db + 两位哈希文件名）
  2. 已解出的 App 容器目录（iMazing 导出 App 数据 / 爱思 / 越狱导出）
     形如 Documents/<账号hash>/wc/wc005_008.db
  3. 上面任一种的 zip 打包
  4. 直接给 .db 文件

核心思路
--------
  先按「结构」找（Manifest.db / 已知路径），
  再按「内容」兜底（SQLite 头 + 存在 MyWC* 表）——这样任何工具导出的都能认。
"""
import atexit
import plistlib
import re
import shutil
import sqlite3
import tarfile
import tempfile
import zipfile
from pathlib import Path

WECHAT_DOMAIN = "AppDomain-com.tencent.mm"
CONTACT_NAME = "WCDB_Contact.sqlite"

# 朋友圈库文件名随微信版本变化：wc005_008.db / wc005_006.db / wc007_*.db …
# 所以按模式匹配，绝不写死具体编号。
DB_RE = re.compile(r"^wc\d*_\d+\.db$", re.I)


def _is_moments_name(name):
    return bool(DB_RE.match(name))


def _is_moments_file(name):
    """含 -wal / -shm 后缀也算。"""
    low = name.lower()
    for suf in ("-wal", "-shm"):
        if low.endswith(suf):
            name = name[:-len(suf)]
            break
    return _is_moments_name(name)


def _is_contact_name(name):
    return name.lower() == CONTACT_NAME.lower()


def _is_contact_file(name):
    """含 -wal / -shm 后缀也算。"""
    low = name.lower()
    for suf in ("-wal", "-shm"):
        if low.endswith(suf):
            low = low[:-len(suf)]
            break
    return low == CONTACT_NAME.lower()


def _is_wanted_file(base):
    return _is_contact_file(base) or _is_moments_file(base)


def _safe_seg(seg, fallback="unknown"):
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (seg or "").strip())
    if not cleaned or cleaned in (".", ".."):
        return fallback
    return cleaned


def _ro_connect(p):
    return sqlite3.connect(Path(p).resolve().as_uri() + "?mode=ro", uri=True)

_TEMP_DIRS = []


def _cleanup_temps():
    for d in _TEMP_DIRS:
        try:
            shutil.rmtree(d, ignore_errors=True)
        except Exception:
            pass


atexit.register(_cleanup_temps)


# ------------------------------------------------------------------ 探测

def _is_sqlite(p):
    try:
        with open(p, "rb") as f:
            return f.read(16).startswith(b"SQLite format 3")
    except OSError:
        return False


def _has_mywc(p):
    if not _is_sqlite(p):
        return False
    con = None
    try:
        con = _ro_connect(p)
        n = con.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name LIKE 'MyWC%'"
        ).fetchone()[0]
        return n > 0
    except sqlite3.Error:
        return False
    finally:
        if con is not None:
            con.close()


def _stats(db):
    con = None
    try:
        con = _ro_connect(db)
        tabs = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        mywc_tabs = [t for t in tabs if t.startswith("MyWC01_")]
        myc = len(mywc_tabs)
        tl = 0
        if "MyWC_Timeline01" in tabs:
            tl = con.execute("SELECT COUNT(*) FROM MyWC_Timeline01").fetchone()[0]
        if tl == 0 and "MyWC_DataItem01" in tabs:
            tl = con.execute("SELECT COUNT(*) FROM MyWC_DataItem01").fetchone()[0]
        if tl == 0 and mywc_tabs:
            for t in mywc_tabs:
                qname = t.replace('"', '""')
                try:
                    n = con.execute('SELECT COUNT(*) FROM "%s"' % qname).fetchone()[0]
                except sqlite3.Error:
                    continue
                if n > 0:
                    tl = n
                    break
        return len(tabs), myc, tl
    except sqlite3.Error:
        return 0, 0, 0
    finally:
        if con is not None:
            con.close()


def _choose_best_db(dbs):
    """在同账号的多个 wc*_*.db 候选中择优（必须含 MyWC* 表，按记录数/表数/体积降序）。"""
    best_db = None
    best_score = None
    for db in dbs:
        if not _has_mywc(db):
            continue
        tables, myc, tl = _stats(db)
        try:
            size = Path(db).stat().st_size
        except OSError:
            size = 0
        score = (tl, myc, tables, size)
        if best_score is None or score > best_score:
            best_score = score
            best_db = db
    return best_db


def _finalize_accounts(accounts):
    """所有文件（含 -wal/-shm）就位后，再为每个账号选出最优主朋友圈库。"""
    out = []
    for a in accounts.values():
        best = _choose_best_db(a.get("dbs") or [])
        if best is None:
            continue
        out.append({"label": a["label"], "db": best, "contact": a.get("contact")})
    return out


def _copy_with_wal(src, dst_dir):
    """连 -wal / -shm 一起复制，否则会丢掉最新数据。"""
    dst_dir.mkdir(parents=True, exist_ok=True)
    dst = dst_dir / src.name
    shutil.copy2(src, dst)
    for suf in ("-wal", "-shm"):
        s = Path(str(src) + suf)
        if s.exists():
            shutil.copy2(s, dst_dir / (src.name + suf))
    return dst


# ------------------------------------------------------------------ Manifest 备份

def _accounts_from_manifest(manifest_path, backup_root, out_root):
    plist = Path(backup_root) / "Manifest.plist"
    if plist.exists():
        try:
            info = plistlib.loads(plist.read_bytes())
        except Exception:
            info = {}
        if info.get("IsEncrypted"):
            raise RuntimeError(
                "这个 iOS 备份是【加密】的，工具读不了。\n"
                "请重新做一个不勾选「加密本地备份」的备份。")

    con = _ro_connect(manifest_path)
    try:
        rows = con.execute(
            "SELECT fileID, relativePath FROM Files WHERE domain=? AND "
            "(relativePath LIKE '%wc%.db%' OR relativePath LIKE ?)",
            (WECHAT_DOMAIN, "%" + CONTACT_NAME + "%")).fetchall()
    except sqlite3.Error as e:
        raise RuntimeError("这个 iOS 备份的 Manifest.db 结构不认识（可能版本太老）：%s" % e)
    finally:
        con.close()

    accounts = {}
    for file_id, rel in rows:
        rel_p = Path(str(rel).replace("\\", "/"))
        base = rel_p.name
        if not _is_wanted_file(base):
            continue
        src = Path(backup_root) / file_id[:2] / file_id
        if not src.exists():
            continue
        parts = rel_p.parts
        acct = parts[1] if len(parts) > 2 and parts[0] == "Documents" else "unknown"
        dst_dir = Path(out_root) / "ios" / _safe_seg(acct) / _safe_seg(rel_p.parent.name, "sub")
        dst_dir.mkdir(parents=True, exist_ok=True)
        dst = dst_dir / base
        shutil.copy2(src, dst)
        a = accounts.setdefault(acct, {"label": acct, "dbs": [], "contact": None})
        if _is_contact_name(base):
            a["contact"] = dst
        elif _is_moments_name(base):
            a["dbs"].append(dst)
    return _finalize_accounts(accounts)


# ------------------------------------------------------------------ App 容器

def _accounts_from_container(root, out_root=None):
    root = Path(root)
    accounts = {}
    cands = set()
    for pat in ("wc*_*.db", "wc*.db"):
        cands.update(root.rglob(pat))

    def _stage_db(db_path, acct, idx):
        if out_root is None:
            return db_path
        dst_dir = Path(out_root) / "container" / _safe_seg(acct) / ("wc_%d" % idx)
        return _copy_with_wal(db_path, dst_dir)

    def _stage_contact(contact_path, acct):
        if contact_path is None or out_root is None:
            return contact_path
        dst_dir = Path(out_root) / "container" / _safe_seg(acct) / "DB"
        return _copy_with_wal(contact_path, dst_dir)

    for idx, db in enumerate(sorted(cands)):
        if not db.is_file() or not _is_moments_name(db.name):
            continue
        if not _is_sqlite(db):
            continue
        acct = db.parent.parent.name if db.parent.name == "wc" else db.parent.name
        # 先连同 -wal/-shm 拷贝到临时目录再打开，绝不触碰/修改原始备份目录
        staged_db = _stage_db(db, acct, idx)
        if not _has_mywc(staged_db):
            continue
        a = accounts.setdefault(acct, {"label": acct, "dbs": [], "contact": None})
        a["dbs"].append(staged_db)
        if a["contact"] is None:
            for cand in (db.parent.parent / "DB" / CONTACT_NAME,
                         db.parent.parent / CONTACT_NAME):
                if cand.is_file():
                    a["contact"] = _stage_contact(cand, acct)
                    break

    # 名字找不到 → 按内容找（覆盖改了文件名的各种导出工具）
    if not accounts:
        idx = 0
        for p in sorted(root.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix.lower() not in (".db", ".sqlite", ".sqlite3", ""):
                continue
            try:
                if p.stat().st_size > 600 * 1024 * 1024:
                    continue
            except OSError:
                continue
            if not _is_sqlite(p):
                continue
            acct = p.parent.parent.name if p.parent.name == "wc" else p.parent.name
            staged_db = _stage_db(p, acct, idx)
            idx += 1
            if _has_mywc(staged_db):
                a = accounts.setdefault(acct, {"label": acct, "dbs": [], "contact": None})
                a["dbs"].append(staged_db)
    return _finalize_accounts(accounts)


# ------------------------------------------------------------------ zip

def _safe_extract_zip_member(zf, info, dst_root):
    """将 zip 条目流式安全解压到 dst_root 下，归一化反斜杠并防止路径穿越。"""
    norm = str(info.filename).replace("\\", "/")
    if norm.endswith("/"):
        return None
    parts = [p for p in norm.split("/") if p and p not in (".", "..") and not p.endswith(":")]
    if not parts:
        return None
    dst = Path(dst_root).joinpath(*parts)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with zf.open(info, "r") as src_f, open(dst, "wb") as out_f:
        shutil.copyfileobj(src_f, out_f, 1024 * 1024)
    return dst


def _accounts_from_zip(zpath, out_root):
    out = Path(out_root) / "unzip"
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zpath) as zf:
        infos = [info for info in zf.infolist() if not info.is_dir()]
        norm_to_info = {}
        for info in infos:
            norm = str(info.filename).replace("\\", "/")
            if not norm.endswith("/"):
                norm_to_info[norm] = info

        # 情形 A：zip 里是 iTunes 备份（含 Manifest.db）→ 只解微信那几个文件
        man = [k for k in norm_to_info if k.rsplit("/", 1)[-1] == "Manifest.db"]
        if man:
            man_key = man[0]
            prefix = man_key[:-len("Manifest.db")]
            plist_key = prefix + "Manifest.plist"
            if plist_key in norm_to_info:
                try:
                    info = plistlib.loads(zf.read(norm_to_info[plist_key]))
                except Exception:
                    info = {}
                if info.get("IsEncrypted"):
                    raise RuntimeError(
                        "这个 iOS 备份是【加密】的，工具读不了。\n"
                        "请重新做一个不勾选「加密本地备份」的备份。")
            man_path = out / "_Manifest.db"
            man_path.write_bytes(zf.read(norm_to_info[man_key]))
            for suf in ("-wal", "-shm"):
                wk = man_key + suf
                if wk in norm_to_info:
                    (out / ("_Manifest.db" + suf)).write_bytes(zf.read(norm_to_info[wk]))
            con = _ro_connect(man_path)
            try:
                rows = con.execute(
                    "SELECT fileID, relativePath FROM Files WHERE domain=? AND "
                    "(relativePath LIKE '%wc%.db%' OR relativePath LIKE ?)",
                    (WECHAT_DOMAIN, "%" + CONTACT_NAME + "%")).fetchall()
            except sqlite3.Error as e:
                raise RuntimeError("zip 里的 Manifest.db 结构不认识（可能版本太老）：%s" % e)
            finally:
                con.close()
            accounts = {}
            for file_id, rel in rows:
                rel_p = Path(str(rel).replace("\\", "/"))
                if not _is_wanted_file(rel_p.name):
                    continue
                member_key = prefix + file_id[:2] + "/" + file_id
                minfo = norm_to_info.get(member_key)
                if minfo is None:
                    continue
                parts = rel_p.parts
                acct = parts[1] if len(parts) > 2 and parts[0] == "Documents" else "unknown"
                dst_dir = out / "ios" / _safe_seg(acct) / _safe_seg(rel_p.parent.name, "sub")
                dst_dir.mkdir(parents=True, exist_ok=True)
                dst = dst_dir / rel_p.name
                with zf.open(minfo, "r") as src_f, open(dst, "wb") as out_f:
                    shutil.copyfileobj(src_f, out_f, 1024 * 1024)
                a = accounts.setdefault(acct, {"label": acct, "dbs": [], "contact": None})
                if _is_contact_name(rel_p.name):
                    a["contact"] = dst
                elif _is_moments_name(rel_p.name):
                    a["dbs"].append(dst)
            return _finalize_accounts(accounts)

        # 情形 B：zip 里直接是 App 容器 → 只解需要的文件（禁止盲目整包解压）
        targets = [info for norm, info in norm_to_info.items()
                   if _is_wanted_file(norm.rsplit("/", 1)[-1])]
        if not targets:
            # 名字被改过时：仅流式嗅探体积合理的 SQLite 候选文件及伴随 -wal/-shm
            picked = []
            picked_keys = set()
            for norm, info in norm_to_info.items():
                if info.file_size > 600 * 1024 * 1024:
                    continue
                base = norm.rsplit("/", 1)[-1]
                suf = Path(base).suffix.lower()
                if suf not in (".db", ".sqlite", ".sqlite3", ""):
                    continue
                try:
                    with zf.open(info, "r") as f:
                        hdr = f.read(16)
                except Exception:
                    continue
                if hdr.startswith(b"SQLite format 3"):
                    picked.append(info)
                    picked_keys.add(norm)
                    for wal_suf in ("-wal", "-shm"):
                        wk = norm + wal_suf
                        if wk in norm_to_info and wk not in picked_keys:
                            picked.append(norm_to_info[wk])
                            picked_keys.add(wk)
            targets = picked
        for info in targets:
            try:
                _safe_extract_zip_member(zf, info, out)
            except Exception:
                pass
    return _accounts_from_container(out, out_root)


def _is_tar(p):
    try:
        with open(p, "rb") as f:
            h = f.read(512)
    except OSError:
        return False
    return h[257:262] == b"ustar" or h[:2] == b"\x1f\x8b"


def _accounts_from_tar(tpath, out_root):
    out = Path(out_root) / "untar"
    out.mkdir(parents=True, exist_ok=True)
    accounts = {}
    with tarfile.open(tpath, "r:*") as tf:
        for m in tf:
            if not m.isfile():
                continue
            n = m.name.replace("\\", "/")
            base = n.rsplit("/", 1)[-1]
            if not _is_wanted_file(base):
                continue
            parts = Path(n).parts
            acct = parts[-3] if len(parts) >= 3 and parts[-2] in ("wc", "DB") else "unknown"
            sub = "wc" if _is_moments_file(base) else "DB"
            dst_dir = out / "ios" / _safe_seg(acct) / sub
            dst_dir.mkdir(parents=True, exist_ok=True)
            dst = dst_dir / base
            fobj = tf.extractfile(m)
            if fobj is None:
                continue
            try:
                dst.write_bytes(fobj.read())
            finally:
                fobj.close()
            a = accounts.setdefault(acct, {"label": acct, "dbs": [], "contact": None})
            if _is_contact_name(base):
                a["contact"] = dst
            elif _is_moments_name(base):
                a["dbs"].append(dst)
    return _finalize_accounts(accounts)


# ------------------------------------------------------------------ 统一入口

def locate_ios(source, workdir=None):
    """返回账号列表（按 Timeline 行数降序，已剔除空账号）。

    每项：{label, db, contact, tables, mywc, timeline}
    """
    src = Path(source)
    tmp = None
    if workdir is None:
        tmp = tempfile.mkdtemp(prefix="wxios_")
        _TEMP_DIRS.append(tmp)
        workdir = tmp

    try:
        accounts = []
        if src.is_file():
            if zipfile.is_zipfile(src):
                accounts = _accounts_from_zip(src, workdir)
            elif _is_tar(src):
                accounts = _accounts_from_tar(src, workdir)
            elif src.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
                if _is_sqlite(src):
                    staged = _copy_with_wal(src, Path(workdir) / "single")
                    if _has_mywc(staged):
                        accounts = [{"label": src.stem, "db": staged, "contact": None}]
                    else:
                        raise RuntimeError(
                            "这个 .db 不是 iOS 朋友圈库（没有 MyWC_* 表）。\n"
                            "  如果它是安卓的 SnsMicroMsg.db，请在第 1 步选「华为」或「我有数据库」。")
                else:
                    accounts = []
        elif src.is_dir():
            manifests = sorted(src.rglob("Manifest.db"))
            if manifests:
                accounts = _accounts_from_manifest(manifests[0], manifests[0].parent, workdir)
            else:
                accounts = _accounts_from_container(src, workdir)
                if not accounts:
                    zips = [p for p in src.rglob("*.zip") if p.is_file()]
                    if zips:
                        accounts = _accounts_from_zip(zips[0], workdir)

        result = []
        for a in accounts:
            tables, myc, tl = _stats(a["db"])
            if tl == 0 and myc <= 1:
                continue                      # 空账号（例如全 0 哈希那个占位）
            a.update(tables=tables, mywc=myc, timeline=tl)
            result.append(a)
        result.sort(key=lambda a: -a["timeline"])
        return result
    finally:
        pass


def describe(accounts):
    """给 TUI 用的一句话摘要。"""
    if not accounts:
        return "没找到微信朋友圈数据库"
    if len(accounts) == 1:
        a = accounts[0]
        return "找到 1 个微信账号（%d 条朋友圈记录）" % a["timeline"]
    return "找到 %d 个微信账号（主号 %d 条，其余 %s）" % (
        len(accounts), accounts[0]["timeline"],
        "/".join(str(a["timeline"]) for a in accounts[1:]))


if __name__ == "__main__":
    import sys
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    accts = locate_ios(sys.argv[1])
    print(describe(accts))
    for a in accts:
        print("  %-34s db=%s" % (a["label"], a["db"]))
        print("  %-34s contact=%s" % ("", a["contact"]))
