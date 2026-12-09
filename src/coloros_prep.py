# -*- coding: utf-8 -*-
"""ColorOS 助手（OPPO / 一加 / realme）电脑备份 → 按需流式解密 → 仅提取 SnsMicroMsg.db*。

容器格式（5AA5）：
    "5AA5" (4B) + 8 位 ASCII 十进制长度 J + 明文 JSON 头 (J 字节) + 加密载荷 (L 字节)
    算法：AES-128-ECB，无 IV；密钥 = sha256(password).hexdigest()[:16] 的 ASCII 字节。
    尾部：仅前 floor(L / 16) * 16 字节加密，末尾 L % 16 字节保持明文。
    校验：JSON 头里的 md5 字段实为明文 SHA-256。
"""
import hashlib
import json
import os
import re
import shutil
import sqlite3
import zipfile
from pathlib import Path

WECHAT_PACKAGE = "com.tencent.mm"
_MAGIC = b"5AA5"
_CHUNK_SIZE = 1024 * 1024  # 1 MiB，必须是 16 的整数倍（AES-ECB 分块对齐）
_MAX_HEADER_LEN = 32 * 1024 * 1024
_TARGET_DB_NAMES = ("SnsMicroMsg.db", "SnsMicroMsg.db-wal", "SnsMicroMsg.db-shm")
_USER_ID_RE = re.compile(r"/data/user/(\d+)/")


def derive_key(password):
    """派生 ColorOS PcTool 5AA5 容器的 16 字节 AES-128-ECB 密钥。"""
    return hashlib.sha256(password.encode("utf-8")).hexdigest()[:16].encode("ascii")


def _safe_acct_name(name):
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (name or "").strip())
    if not cleaned or cleaned in (".", ".."):
        return "default"
    return cleaned


def _read_container_header(path):
    """读取 5AA5 容器的明文 JSON 头。非 5AA5 文件返回 None。"""
    try:
        with open(path, "rb") as f:
            if f.read(4) != _MAGIC:
                return None
            raw_len = f.read(8)
            if len(raw_len) != 8 or not raw_len.isdigit():
                return None
            jlen = int(raw_len)
            if jlen <= 0 or jlen > _MAX_HEADER_LEN:
                return None
            raw_json = f.read(jlen)
            if len(raw_json) != jlen:
                return None
            meta = json.loads(raw_json.decode("utf-8"))
            if not isinstance(meta, dict):
                return None
            return meta, 12 + jlen
    except (OSError, ValueError, UnicodeDecodeError):
        return None


def _extract_acct(android_path, user_id=0):
    """从安卓内部路径提取账号目录名（分身/多用户加 u<id>_ 前缀避免冲突）。"""
    norm = (android_path or "").replace("\\", "/")
    uid = user_id
    if not uid:
        m = _USER_ID_RE.search(norm)
        if m:
            try:
                uid = int(m.group(1))
            except ValueError:
                uid = 0
    parts = [p for p in norm.split("/") if p]
    acct = _safe_acct_name(parts[-2] if len(parts) >= 2 else "default")
    if uid:
        return "u%d_%s" % (uid, acct)
    return acct


def _iter_candidate_files(root):
    """定位可能包含应用数据的目录并遍历文件（优先仅扫描 App 子目录）。"""
    root = Path(root)
    app_dir = root / "App"
    scan_dir = app_dir if app_dir.is_dir() else root
    for dirpath, _dirnames, filenames in os.walk(scan_dir):
        filenames.sort()
        for fn in filenames:
            yield Path(dirpath) / fn


def _scan_backup(root):
    """扫描所有 5AA5 明文头，找出包含 SnsMicroMsg.db* 的容器。"""
    total_containers = 0
    has_wechat = False
    hits = []

    for fpath in _iter_candidate_files(root):
        hdr = _read_container_header(fpath)
        if hdr is None:
            continue
        meta, payload_offset = hdr
        total_containers += 1

        pkg = meta.get("packageName") or ""
        if pkg == WECHAT_PACKAGE:
            has_wechat = True

        zinfo = meta.get("zipInfo")
        is_zip = isinstance(zinfo, dict) and isinstance(zinfo.get("fileList"), list) and bool(zinfo["fileList"])
        user_id = meta.get("userId") or 0
        matched = []

        if is_zip:
            for member in zinfo["fileList"]:
                if not isinstance(member, str):
                    continue
                norm = member.replace("\\", "/")
                if WECHAT_PACKAGE in norm:
                    has_wechat = True
                base = norm.rsplit("/", 1)[-1]
                if base in _TARGET_DB_NAMES:
                    matched.append({
                        "member": norm,
                        "base": base,
                        "acct": _extract_acct(norm, user_id),
                    })
        else:
            path_str = meta.get("path") or meta.get("originPath") or meta.get("name") or ""
            norm = str(path_str).replace("\\", "/")
            if WECHAT_PACKAGE in norm:
                has_wechat = True
            base = norm.rsplit("/", 1)[-1]
            if base in _TARGET_DB_NAMES:
                matched.append({
                    "member": norm,
                    "base": base,
                    "acct": _extract_acct(norm, user_id),
                })

        if matched:
            try:
                fsize = fpath.stat().st_size
            except OSError:
                fsize = 0
            hits.append({
                "path": fpath,
                "meta": meta,
                "offset": payload_offset,
                "is_zip": is_zip,
                "matched": matched,
                "file_size": fsize,
            })

    return total_containers, has_wechat, hits


def is_coloros_backup_dir(root):
    """快速判断目录是否像 ColorOS 助手（5AA5）备份目录。"""
    root = Path(root)
    if not root.is_dir():
        return False
    app_dir = root / "App"
    if app_dir.is_dir() and ((root / "check.ini").is_file() or (root / "backupData").is_file()):
        return True
    # 兼容直接拖入 App 目录或精简后的 5AA5 目录
    scan_dir = app_dir if app_dir.is_dir() else root
    try:
        checked = 0
        for p in scan_dir.iterdir():
            if not p.is_file():
                continue
            checked += 1
            if _read_container_header(p) is not None:
                return True
            if checked >= 32:
                break
    except OSError:
        return False
    return False


def validate_backup(root):
    """校验 ColorOS 助手备份目录，并利用明文头提前确认是否含朋友圈库。"""
    root = Path(root)
    if not root.is_dir():
        return False, "这个路径不是文件夹"

    total, has_wechat, hits = _scan_backup(root)
    if total == 0:
        if (root / "check.ini").is_file() or (root / "backupData").is_file():
            return False, "看起来是 ColorOS 助手备份，但 App 目录里没有找到应用数据容器（备份时可能没勾「应用与数据」）"
        return False, "没找到 ColorOS 助手的 5AA5 备份文件 —— 请选择具体备份文件夹（内含 App 目录）"

    has_main_db = any(
        m["base"] == "SnsMicroMsg.db"
        for item in hits
        for m in item["matched"]
    )
    if not has_main_db:
        if has_wechat:
            return False, "找到微信备份，但未包含 SnsMicroMsg.db（可能仅备份了安装包，或未浏览过朋友圈）"
        return False, "找到 %d 个 ColorOS 备份容器，但里面没有微信（%s）的朋友圈数据" % (total, WECHAT_PACKAGE)

    total_mb = sum(item["file_size"] for item in hits) / 1048576.0
    return True, "看起来是 ColorOS 助手备份（已定位微信朋友圈数据，需解密 %d 个容器，约 %.1f MB）" % (
        len(hits), total_mb
    )


def _stream_decrypt_to_file(src_path, offset, dst_path, key=None):
    """流式读取 5AA5 载荷（可选 AES-128-ECB 解密），写入 dst_path 并返回明文 SHA-256。"""
    cipher = None
    if key is not None:
        try:
            from Crypto.Cipher import AES
        except ImportError:
            raise RuntimeError("缺少依赖 pycryptodome，请先运行：pip install pycryptodome")
        cipher = AES.new(key, AES.MODE_ECB)

    h = hashlib.sha256()
    with open(src_path, "rb") as src_f, open(dst_path, "wb") as out_f:
        src_f.seek(offset)
        carry = b""
        while True:
            chunk = src_f.read(_CHUNK_SIZE)
            if not chunk:
                break
            if cipher is None:
                h.update(chunk)
                out_f.write(chunk)
                continue
            buf = carry + chunk
            full = len(buf) - (len(buf) % 16)
            if full:
                pt = cipher.decrypt(buf[:full])
                h.update(pt)
                out_f.write(pt)
            carry = buf[full:]
        if carry:
            # ColorOS PcTool 协议：末尾不足 16 字节的尾块保持明文
            h.update(carry)
            out_f.write(carry)
    return h.hexdigest()


def _find_zip_member(zf, target):
    """在批次 ZIP 中定位目标成员（兼容前导斜杠与反斜杠差异）。"""
    wanted = "/" + target["member"].replace("\\", "/").lstrip("/")
    wanted_no_slash = wanted.lstrip("/")
    exact = {}
    for info in zf.infolist():
        if info.is_dir():
            continue
        norm = info.filename.replace("\\", "/")
        exact[norm] = info
        exact["/" + norm.lstrip("/")] = info
        exact[norm.lstrip("/")] = info
    if wanted in exact:
        return exact[wanted]
    if wanted_no_slash in exact:
        return exact[wanted_no_slash]

    # 兜底按 <父目录>/<文件名> 或 /<文件名> 后缀匹配
    parts = [p for p in target["member"].replace("\\", "/").split("/") if p]
    acct_tail = ("/" + parts[-2] + "/" + parts[-1]) if len(parts) >= 2 else ("/" + target["base"])
    base_tail = "/" + target["base"]
    fallback = None
    for info in zf.infolist():
        if info.is_dir():
            continue
        norm = "/" + info.filename.replace("\\", "/").lstrip("/")
        if norm.endswith(acct_tail):
            return info
        if norm.endswith(base_tail) and fallback is None:
            fallback = info
    return fallback


def decrypt_and_extract(backup_dir, password, workdir, on_line=None):
    """按需流式解密 ColorOS 5AA5 容器并仅抽出 SnsMicroMsg.db*。返回最大主库路径。"""
    backup_dir = Path(backup_dir)
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)

    total, _has_wechat, hits = _scan_backup(backup_dir)
    if total == 0:
        raise RuntimeError("备份目录里没找到任何 ColorOS 5AA5 容器")
    if not hits:
        raise RuntimeError("备份里没找到微信朋友圈数据库（SnsMicroMsg.db）")

    # 优先解密体积最小的容器，错密码可毫秒级快速失败
    hits.sort(key=lambda item: item["file_size"])
    key = derive_key(password) if password else None

    db_dir = work / "sns"
    if db_dir.exists():
        shutil.rmtree(db_dir, ignore_errors=True)
    db_dir.mkdir(parents=True, exist_ok=True)

    tmp_dir = work / "_cos_tmp"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir, ignore_errors=True)
    tmp_dir.mkdir(parents=True, exist_ok=True)

    found_dbs = []
    try:
        for idx, item in enumerate(hits, 1):
            fpath = item["path"]
            meta = item["meta"]
            expected_sha = (meta.get("md5") or "").strip().lower()
            label = meta.get("name") or fpath.name
            if on_line:
                on_line("解密容器 (%d/%d)：%s（%.1f MB）" % (
                    idx, len(hits), label, item["file_size"] / 1048576.0))

            if item["is_zip"]:
                tmp_zip = tmp_dir / ("%d_%s.zip" % (idx, fpath.name))
                try:
                    actual_sha = _stream_decrypt_to_file(fpath, item["offset"], tmp_zip, key=key)
                    if expected_sha and actual_sha != expected_sha:
                        if key is None:
                            raise RuntimeError("这个备份已加密，请输入备份密码。")
                        raise RuntimeError("备份密码错误或容器已损坏（SHA-256 校验失败：%s）" % label)
                    try:
                        with zipfile.ZipFile(tmp_zip, "r") as zf:
                            for m in item["matched"]:
                                zinfo = _find_zip_member(zf, m)
                                if zinfo is None:
                                    continue
                                acct_dir = db_dir / m["acct"]
                                acct_dir.mkdir(parents=True, exist_ok=True)
                                dst = acct_dir / m["base"]
                                with zf.open(zinfo, "r") as src_f, open(dst, "wb") as out_f:
                                    shutil.copyfileobj(src_f, out_f, _CHUNK_SIZE)
                                if m["base"] == "SnsMicroMsg.db":
                                    if dst not in found_dbs:
                                        found_dbs.append(dst)
                                    if on_line:
                                        on_line("已提取 %s/%s（%.1f MB）" % (
                                            m["acct"], m["base"], dst.stat().st_size / 1048576.0))
                    except zipfile.BadZipFile:
                        if key is None:
                            raise RuntimeError("这个备份已加密，请输入备份密码。")
                        raise RuntimeError("备份密码错误或批次 ZIP 已损坏（%s）" % label)
                finally:
                    if tmp_zip.exists():
                        try:
                            tmp_zip.unlink()
                        except OSError:
                            pass
            else:
                m = item["matched"][0]
                acct_dir = db_dir / m["acct"]
                acct_dir.mkdir(parents=True, exist_ok=True)
                dst = acct_dir / m["base"]
                actual_sha = _stream_decrypt_to_file(fpath, item["offset"], dst, key=key)
                if expected_sha and actual_sha != expected_sha:
                    if key is None:
                        raise RuntimeError("这个备份已加密，请输入备份密码。")
                    raise RuntimeError("备份密码错误或容器已损坏（SHA-256 校验失败：%s）" % label)
                if m["base"] == "SnsMicroMsg.db":
                    if dst not in found_dbs:
                        found_dbs.append(dst)
                    if on_line:
                        on_line("已提取 %s/%s（%.1f MB）" % (
                            m["acct"], m["base"], dst.stat().st_size / 1048576.0))

        # 若临时目录中存在 -wal 但缺 -shm，触发一次轻量打开以便只读模式合并读取 WAL
        for dbp in found_dbs:
            wal_p = Path(str(dbp) + "-wal")
            shm_p = Path(str(dbp) + "-shm")
            if wal_p.exists() and not shm_p.exists():
                try:
                    con = sqlite3.connect(str(dbp))
                    con.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    con.close()
                except sqlite3.Error:
                    pass
    except Exception:
        shutil.rmtree(db_dir, ignore_errors=True)
        raise
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    if not found_dbs:
        raise RuntimeError("解密完成但未提取到 SnsMicroMsg.db")
    found_dbs.sort(key=lambda p: p.stat().st_size, reverse=True)
    return found_dbs[0]
