# -*- coding: utf-8 -*-
"""华为 HiSuite 备份 → 流式解密微信模块 → 仅提取 SnsMicroMsg.db。"""
import binascii
import hashlib
import hmac
import importlib.util
import os
import re
import shutil
import tarfile
from pathlib import Path

WECHAT_MODULE = "com.tencent.mm"
_CHUNK_SIZE = 1024 * 1024
_TARGET_DB_NAMES = ("SnsMicroMsg.db", "SnsMicroMsg.db-wal", "SnsMicroMsg.db-shm")


class _DecryptAuthError(RuntimeError):
    """备份密码错误或 GCM / HMAC 校验失败。"""


def find_decryptor():
    here = Path(__file__).resolve().parent
    cands = []
    env = os.environ.get("WXTOOL_DECRYPTOR")      # 开发调试用，正式包不需要
    if env:
        cands.append(Path(env))
    cands += [
        here / "vendor" / "kobackup-decrypt" / "kobackup_decrypt.py",
        here.parent / "vendor" / "kobackup-decrypt" / "kobackup_decrypt.py",
        here.parent / "third_party" / "kobackup-decrypt" / "kobackup_decrypt.py",
    ]
    for c in cands:
        if c.exists():
            return c
    hits = list(here.rglob("kobackup_decrypt.py"))
    return hits[0] if hits else None


def _natural_sort_key(path):
    """自然数字排序，确保 com.tencent.mm2.tar 排在 com.tencent.mm10.tar 之前。"""
    parts = []
    for tok in re.split(r"(\d+)", Path(path).name):
        if not tok:
            continue
        if tok.isdigit():
            parts.append((0, int(tok)))
        else:
            parts.append((1, tok.lower()))
    return parts


def _find_wechat_tars(backup_dir, module_name=WECHAT_MODULE):
    """查找并按自然顺序排列微信数据分卷 .tar 文件。"""
    backup_dir = Path(backup_dir)
    tar_dir = backup_dir / ("%s_appDataTar" % module_name)
    files = []
    if tar_dir.is_dir():
        files = [f for f in tar_dir.iterdir() if f.is_file() and f.suffix.lower() == ".tar"]
    if not files:
        twin = backup_dir / ("%s#TwinApp.tar" % module_name)
        if twin.is_file():
            files = [twin]
    if not files:
        files = [f for f in backup_dir.rglob("%s*.tar" % module_name) if f.is_file()]
    files.sort(key=_natural_sort_key)
    return files


def validate_backup(root):
    root = Path(root)
    if not root.is_dir():
        return False, "这个路径不是文件夹"
    if not (root / "info.xml").exists():
        return False, "没找到 info.xml —— 这看起来不是 HiSuite 备份目录"
    tars = _find_wechat_tars(root)
    if not tars:
        return False, "没找到 com.tencent.mm*.tar —— 备份时可能没勾「应用数据」"
    return True, "看起来是 HiSuite 备份（%d 个数据分卷）" % len(tars)


def _load_decryptor_module(tool_path):
    """加载 kobackup_decrypt.py（复用其 info.xml 解析与密钥派生逻辑）。"""
    try:
        import Crypto.Cipher.AES  # noqa: F401
    except ImportError:
        raise RuntimeError("缺少依赖 pycryptodome，请先运行：pip install pycryptodome")
    spec = importlib.util.spec_from_file_location("_kobackup_decrypt_mod", str(tool_path))
    if spec is None or spec.loader is None:
        raise RuntimeError("无法加载解密脚本：%s" % tool_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _verify_file_hmac_stream(filepath, password, check_entry):
    """流式校验 checkMsgV3 的 HMAC，避免将整块分卷读入内存。"""
    if not check_entry or len(check_entry) < 128:
        return None
    expected_hmac = check_entry[:64]
    seed_hex = check_entry[64:128]
    try:
        seed_bytes = binascii.unhexlify(seed_hex)
    except (ValueError, binascii.Error):
        return None
    pbkdf2_result = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), seed_bytes, 5000, dklen=32
    )
    hmac_key = pbkdf2_result.hex().encode("ascii")
    hm = hmac.new(hmac_key, digestmod=hashlib.sha256)
    with open(filepath, "rb") as f:
        while True:
            chunk = f.read(_CHUNK_SIZE)
            if not chunk:
                break
            hm.update(chunk)
    return hmac.compare_digest(hm.hexdigest(), expected_hmac)


class _DecryptedTarStream:
    """按分卷顺序流式解密并拼接为单一 tar 字节流（恒定内存，不写整包到磁盘）。"""

    def __init__(self, files, key=None, nonce=None, on_line=None):
        self._files = list(files)
        self._key = key
        self._nonce = nonce
        self._on_line = on_line
        self._idx = 0
        self._fh = None
        self._cipher = None
        self._rem = 0
        self._verified_count = 0

    def _emit(self, msg):
        if self._on_line:
            self._on_line(msg)

    def _open_next(self):
        if self._idx >= len(self._files):
            return False
        path = self._files[self._idx]
        self._emit("解密分卷 (%d/%d)：%s" % (self._idx + 1, len(self._files), path.name))
        size = path.stat().st_size
        if self._key is not None:
            if size < 16:
                raise _DecryptAuthError("备份分卷损坏（文件过短）：%s" % path.name)
            from Crypto.Cipher import AES
            self._fh = open(path, "rb")
            self._cipher = AES.new(self._key, AES.MODE_GCM, nonce=self._nonce)
            self._rem = size - 16
        else:
            self._fh = open(path, "rb")
            self._cipher = None
            self._rem = size
        return True

    def _finish_current(self):
        path = self._files[self._idx]
        fh = self._fh
        cipher = self._cipher
        self._fh = None
        self._cipher = None
        self._rem = 0
        try:
            if cipher is not None:
                tag = fh.read(16)
                if len(tag) != 16:
                    raise _DecryptAuthError("备份分卷缺少 GCM 校验标签：%s" % path.name)
                try:
                    cipher.verify(tag)
                except ValueError:
                    raise _DecryptAuthError(
                        "备份密码错误或分卷已损坏（GCM 校验失败：%s）" % path.name
                    )
                self._verified_count += 1
        finally:
            if fh is not None:
                fh.close()
        self._idx += 1

    def read(self, size=-1):
        if size is None or size < 0:
            size = _CHUNK_SIZE
        if size == 0:
            return b""
        buf = bytearray()
        while len(buf) < size:
            if self._fh is None:
                if not self._open_next():
                    break
            if self._rem == 0:
                self._finish_current()
                continue
            want = min(size - len(buf), self._rem)
            raw = self._fh.read(want)
            if not raw:
                self._finish_current()
                raise _DecryptAuthError("备份分卷读取提前结束")
            self._rem -= len(raw)
            if self._cipher is not None:
                buf.extend(self._cipher.decrypt(raw))
            else:
                buf.extend(raw)
            if self._rem == 0:
                self._finish_current()
        return bytes(buf)

    def verify_remaining(self):
        """校验当前已打开分卷尾部（例如 tar 结束块之后的填充字节）的 GCM 标签。"""
        if self._fh is not None:
            while self._rem > 0:
                raw = self._fh.read(min(_CHUNK_SIZE, self._rem))
                if not raw:
                    break
                self._rem -= len(raw)
                if self._cipher is not None:
                    self._cipher.decrypt(raw)
            self._finish_current()

    def close(self):
        if self._fh is not None:
            try:
                self._fh.close()
            finally:
                self._fh = None
                self._cipher = None
                self._rem = 0

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def _safe_acct_name(name):
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (name or "").strip())
    if not cleaned or cleaned in (".", ".."):
        return "default"
    return cleaned


def decrypt_and_extract(backup_dir, password, workdir, on_line=None):
    """流式解密微信模块并仅抽出 SnsMicroMsg.db*。返回主库路径。"""
    backup_dir = Path(backup_dir)
    work = Path(workdir)
    work.mkdir(parents=True, exist_ok=True)
    tool = find_decryptor()
    if not tool:
        raise RuntimeError("找不到 kobackup_decrypt.py（解密工具没随包带上）")

    dec_mod = _load_decryptor_module(tool)
    try:
        info = dec_mod.parse_info_xml(backup_dir)
    except FileNotFoundError as e:
        raise RuntimeError("读取备份信息失败：%s" % e)

    modules = info.get("modules") or {}
    mod_info = modules.get(WECHAT_MODULE)
    tars = _find_wechat_tars(backup_dir, WECHAT_MODULE)
    if not tars:
        raise RuntimeError("备份里没找到微信数据分卷（com.tencent.mm*.tar）")

    enc_msg_hex = mod_info.get("encMsgV3") if mod_info else None
    key = nonce = None
    if enc_msg_hex:
        if not info.get("encrypt_openssl"):
            raise RuntimeError(
                "该华为备份未启用 encrypt_openssl（可能是旧版 AES-CTR 加密格式），暂不支持解密。"
            )
        if not password:
            raise RuntimeError("这个备份已加密，请输入备份密码。")
        try:
            enc_msg_bytes = binascii.unhexlify(enc_msg_hex)
        except (ValueError, binascii.Error):
            raise RuntimeError("info.xml 中的 encMsgV3 格式异常")
        if len(enc_msg_bytes) < 48:
            raise RuntimeError("info.xml 中的加密参数长度不足")
        salt = enc_msg_bytes[:32]
        nonce = enc_msg_bytes[32:]
        key = dec_mod.derive_key(password, salt, iterations=10000)

        # 用第一个分卷快速验证密码（checkMsgV3 HMAC）
        check_entries = dec_mod.parse_check_msg((mod_info or {}).get("checkMsgV3") or "")
        first_name = tars[0].name
        if first_name in check_entries:
            if on_line:
                on_line("正在校验备份密码（%s）…" % first_name)
            ok = _verify_file_hmac_stream(tars[0], password, check_entries[first_name])
            if ok is False:
                raise RuntimeError("备份密码错误（校验和不匹配）")

    # 清理旧残留，避免旧运行遗留的 -wal/-shm 或旧 dec 目录污染结果
    db_dir = work / "sns"
    if db_dir.exists():
        shutil.rmtree(db_dir, ignore_errors=True)
    db_dir.mkdir(parents=True, exist_ok=True)
    old_dec = work / "dec"
    if old_dec.exists():
        shutil.rmtree(old_dec, ignore_errors=True)

    found_dbs = []
    try:
        with _DecryptedTarStream(tars, key=key, nonce=nonce, on_line=on_line) as stream:
            try:
                with tarfile.open(fileobj=stream, mode="r|") as tf:
                    for m in tf:
                        if not m.isfile():
                            continue
                        n = m.name.replace("\\", "/")
                        parts = [p for p in n.split("/") if p]
                        if not parts:
                            continue
                        base = parts[-1]
                        if base not in _TARGET_DB_NAMES:
                            continue
                        acct = _safe_acct_name(parts[-2] if len(parts) >= 2 else "default")
                        acct_dir = db_dir / acct
                        acct_dir.mkdir(parents=True, exist_ok=True)
                        fobj = tf.extractfile(m)
                        if fobj is None:
                            continue
                        dst = acct_dir / base
                        try:
                            with open(dst, "wb") as out_f:
                                shutil.copyfileobj(fobj, out_f, _CHUNK_SIZE)
                        finally:
                            fobj.close()
                        if base == "SnsMicroMsg.db":
                            found_dbs.append(dst)
                            if on_line:
                                on_line("已提取 %s/%s（%.1f MB）" % (
                                    acct, base, dst.stat().st_size / 1048576))
            except tarfile.TarError as e:
                if key is not None:
                    raise RuntimeError("解密失败：备份密码错误或备份文件已损坏（%s）" % e)
                raise RuntimeError("读取备份 tar 归档失败：%s" % e)
            stream.verify_remaining()
    except Exception:
        shutil.rmtree(db_dir, ignore_errors=True)
        raise

    if not found_dbs:
        raise RuntimeError("tar 里没找到 SnsMicroMsg.db")
    found_dbs.sort(key=lambda p: p.stat().st_size, reverse=True)
    return found_dbs[0]
