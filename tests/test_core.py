# -*- coding: utf-8 -*-
"""核心模块单元测试（纯 Python 标准库）。"""
import csv
import datetime as dt
import io
import json
import plistlib
import sqlite3
import sys
import tarfile
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path

try:
    from Crypto.Cipher import AES as _AES
except ImportError:
    _AES = None

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import android_prep
import build as build_mod
import coloros_prep
import downloader
import ios_find
import isaac64
import main as main_mod
import naming
import sns_db


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_bytes(field, data):
    return _varint((field << 3) | 2) + _varint(len(data)) + data


def _pb_int(field, val):
    return _varint((field << 3) | 0) + _varint(val)


class TestIsaac64(unittest.TestCase):
    def test_decrypt_roundtrip_and_sniff(self):
        key = 12345678901234567
        plain_jpg = b"\xff\xd8\xff\xe0" + b"payload-bytes" * 4
        enc = isaac64.decrypt(plain_jpg, key)
        self.assertNotEqual(enc, plain_jpg)
        self.assertIsNone(isaac64.sniff(enc))
        dec = isaac64.decrypt(enc, key)
        self.assertEqual(dec, plain_jpg)
        self.assertEqual(isaac64.sniff(dec), "jpg")
        self.assertEqual(isaac64.sniff(b"\x89PNG\r\n\x1a\n"), "png")
        self.assertEqual(isaac64.sniff(b"RIFF\x00\x00\x00\x00WEBP"), "webp")
        self.assertEqual(isaac64.sniff(b"GIF89a"), "gif")


class TestNaming(unittest.TestCase):
    def test_emoji_truncation_to_empty(self):
        s = "\U0001F600" * 45 + "abc"
        self.assertEqual(naming.clean_text(s, maxlen=40), "")

    def test_safe_folder_windows_reserved(self):
        self.assertEqual(main_mod.safe_folder("CON", "fb"), "CON_")
        self.assertEqual(main_mod.safe_folder("nul", "fb"), "nul_")
        self.assertEqual(main_mod.safe_folder("CON.txt", "fb"), "CON_.txt")
        self.assertEqual(main_mod.safe_folder("a\nb\x07c", "fb"), "a_b_c")
        self.assertEqual(main_mod.safe_folder("正常名字", "fb"), "正常名字")
        self.assertEqual(main_mod.safe_folder("   ", "fb"), "fb")

    def test_assign_folders_disambiguates_duplicate_names(self):
        t = dt.datetime(2025, 6, 1, 12, 0, tzinfo=sns_db.TZ)
        people = {
            "u_1": [{"snsId": "1", "time": t, "text": "", "media": [{"url": "u"}]}],
            "u_2": [{"snsId": "2", "time": t, "text": "", "media": [{"url": "u"}]}],
            "u_3": [{"snsId": "3", "time": t, "text": "", "media": [{"url": "u"}]}],
        }
        names = {
            "u_1": {"remark": "Alice", "nick": "", "friend": True},
            "u_2": {"remark": "alice", "nick": "", "friend": True},
            "u_3": {"remark": "Bob", "nick": "", "friend": True},
        }
        rows = main_mod.build_rows(people, names)
        by_id = {r["wxid"]: r["folder"] for r in rows}
        self.assertEqual(by_id["u_3"], "Bob")
        self.assertNotEqual(by_id["u_1"].lower(), by_id["u_2"].lower())
        self.assertTrue(by_id["u_1"].startswith("Alice_"))
        self.assertTrue(by_id["u_2"].startswith("alice_"))

    def test_plan_texts_disambiguates_same_day(self):
        t = dt.datetime(2025, 6, 1, 12, 0, tzinfo=sns_db.TZ)
        posts = [
            {"snsId": "101", "time": t, "text": "同一天"},
            {"snsId": "102", "time": t, "text": "同一天"},
        ]
        res = naming.plan_texts(posts, maxlen=40)
        self.assertEqual(len(set(res)), 2)
        self.assertTrue(res[0].startswith("同一天-"))


class TestIosFind(unittest.TestCase):
    def test_manifest_preserves_wal_and_rejects_encrypted_zip(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src_db = td / "orig.db"
            con = sqlite3.connect(src_db)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("CREATE TABLE MyWC_Timeline01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            con.execute(
                "INSERT INTO MyWC_Timeline01 VALUES (1, ?)",
                (_pb_bytes(5, b"user_a") + _pb_int(7, 1700000000),),
            )
            con.commit()
            wal_path = Path(str(src_db) + "-wal")
            self.assertTrue(wal_path.exists() and wal_path.stat().st_size > 0)

            broot = td / "itunes_backup"
            fid_db = "aa" + "1" * 38
            fid_wal = "bb" + "2" * 38
            (broot / "aa").mkdir(parents=True)
            (broot / "bb").mkdir(parents=True)
            (broot / "aa" / fid_db).write_bytes(src_db.read_bytes())
            (broot / "bb" / fid_wal).write_bytes(wal_path.read_bytes())
            con.close()

            man = sqlite3.connect(broot / "Manifest.db")
            man.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
            man.execute(
                "INSERT INTO Files VALUES (?, ?, ?)",
                (fid_db, ios_find.WECHAT_DOMAIN, "Documents/acct123/wc/wc005_008.db"),
            )
            man.execute(
                "INSERT INTO Files VALUES (?, ?, ?)",
                (fid_wal, ios_find.WECHAT_DOMAIN, "Documents/acct123/wc/wc005_008.db-wal"),
            )
            man.commit()
            man.close()

            accts = ios_find.locate_ios(broot)
            self.assertEqual(len(accts), 1)
            self.assertEqual(accts[0]["timeline"], 1)
            self.assertEqual(accts[0]["db"].name, "wc005_008.db")
            self.assertTrue((accts[0]["db"].parent / "wc005_008.db-wal").exists())

            ezip = td / "enc.zip"
            with zipfile.ZipFile(ezip, "w") as zf:
                zf.write(broot / "Manifest.db", "backup/Manifest.db")
                zf.writestr("backup/Manifest.plist", plistlib.dumps({"IsEncrypted": True}))
            with self.assertRaises(RuntimeError) as ctx:
                ios_find.locate_ios(ezip)
            self.assertIn("加密", str(ctx.exception))

    def test_tar_matches_contact_db_to_account(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            dbp = td / "wc005_008.db"
            con = sqlite3.connect(dbp)
            con.execute("CREATE TABLE MyWC_Timeline01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            con.execute("INSERT INTO MyWC_Timeline01 VALUES (1, ?)", (_pb_bytes(5, b"user_x"),))
            con.commit()
            con.close()

            cp = td / "WCDB_Contact.sqlite"
            con = sqlite3.connect(cp)
            con.execute("CREATE TABLE Friend (userName TEXT, dbContactRemark BLOB, type INTEGER)")
            con.commit()
            con.close()

            tp = td / "ios.tar"
            with tarfile.open(tp, "w") as tf:
                tf.add(dbp, arcname="Documents/acctXYZ/wc/wc005_008.db")
                tf.add(cp, arcname="Documents/acctXYZ/DB/WCDB_Contact.sqlite")

            accts = ios_find.locate_ios(tp)
            self.assertEqual(len(accts), 1)
            self.assertEqual(accts[0]["label"], "acctXYZ")
            self.assertIsNotNone(accts[0]["contact"])
            self.assertEqual(accts[0]["contact"].name, "WCDB_Contact.sqlite")

    def test_multiple_wc_dbs_picks_richer_not_last(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            rich_db = td / "wc005_008.db"
            con = sqlite3.connect(rich_db)
            con.execute("CREATE TABLE MyWC_Timeline01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            for i in range(1, 4):
                con.execute("INSERT INTO MyWC_Timeline01 VALUES (?, ?)", (i, _pb_bytes(5, b"u1")))
            con.commit()
            con.close()

            empty_db = td / "wc009_001.db"
            con = sqlite3.connect(empty_db)
            con.execute("CREATE TABLE OtherTable (Id INTEGER PRIMARY KEY)")
            con.commit()
            con.close()

            broot = td / "itunes_multi"
            fid1 = "aa" + "1" * 38
            fid2 = "bb" + "2" * 38
            (broot / "aa").mkdir(parents=True)
            (broot / "bb").mkdir(parents=True)
            (broot / "aa" / fid1).write_bytes(rich_db.read_bytes())
            (broot / "bb" / fid2).write_bytes(empty_db.read_bytes())

            man = sqlite3.connect(broot / "Manifest.db")
            man.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
            man.execute(
                "INSERT INTO Files VALUES (?, ?, ?)",
                (fid1, ios_find.WECHAT_DOMAIN, "Documents/acctM/wc/wc005_008.db"),
            )
            man.execute(
                "INSERT INTO Files VALUES (?, ?, ?)",
                (fid2, ios_find.WECHAT_DOMAIN, "Documents/acctM/wc/wc009_001.db"),
            )
            man.commit()
            man.close()

            accts = ios_find.locate_ios(broot)
            self.assertEqual(len(accts), 1)
            self.assertEqual(accts[0]["db"].name, "wc005_008.db")
            self.assertEqual(accts[0]["timeline"], 3)

    def test_container_mode_stages_wal_without_touching_source(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            wc_dir = td / "container" / "Documents" / "acctRO" / "wc"
            wc_dir.mkdir(parents=True)
            orig_db = wc_dir / "wc005_008.db"
            con = sqlite3.connect(orig_db)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("CREATE TABLE MyWC_Timeline01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            con.execute("INSERT INTO MyWC_Timeline01 VALUES (1, ?)", (_pb_bytes(5, b"u_ro"),))
            con.commit()
            # 拷贝出 wal 内容再关闭前保留 wal，模拟只读备份目录（无 -shm）
            wal_bytes = Path(str(orig_db) + "-wal").read_bytes()
            db_bytes = orig_db.read_bytes()
            con.close()

            orig_db.write_bytes(db_bytes)
            Path(str(orig_db) + "-wal").write_bytes(wal_bytes)
            shm_p = Path(str(orig_db) + "-shm")
            if shm_p.exists():
                shm_p.unlink()

            accts = ios_find.locate_ios(td / "container")
            self.assertEqual(len(accts), 1)
            self.assertEqual(accts[0]["timeline"], 1)
            self.assertNotEqual(accts[0]["db"].resolve(), orig_db.resolve())
            self.assertFalse(shm_p.exists())

    def test_windows_backslash_zip_and_no_full_extract_fallback(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            man_db = td / "Manifest.db"
            con = sqlite3.connect(man_db)
            con.execute("CREATE TABLE Files (fileID TEXT, domain TEXT, relativePath TEXT)")
            con.commit()
            con.close()

            # 1) 反斜杠路径 zip 中的加密备份仍须拦截
            ezip = td / "win_enc.zip"
            with zipfile.ZipFile(ezip, "w") as zf:
                zf.writestr(zipfile.ZipInfo("backup\\Manifest.db"), man_db.read_bytes())
                zf.writestr(
                    zipfile.ZipInfo("backup\\Manifest.plist"),
                    plistlib.dumps({"IsEncrypted": True}),
                )
            with self.assertRaises(RuntimeError) as ctx:
                ios_find.locate_ios(ezip)
            self.assertIn("加密", str(ctx.exception))

            # 2) 无匹配文件名时仅抽取 SQLite 候选，不盲目解压非 DB 杂文件
            renamed_db = td / "custom_moments.db"
            con = sqlite3.connect(renamed_db)
            con.execute("CREATE TABLE MyWC_DataItem01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            con.execute("INSERT INTO MyWC_DataItem01 VALUES (1, ?)", (_pb_bytes(5, b"u_di"),))
            con.execute("INSERT INTO MyWC_DataItem01 VALUES (2, ?)", (_pb_bytes(5, b"u_di"),))
            con.commit()
            con.close()

            fzip = td / "fallback.zip"
            with zipfile.ZipFile(fzip, "w") as zf:
                zf.writestr("acctA/custom_moments.db", renamed_db.read_bytes())
                zf.writestr("acctA/huge_video.mp4", b"NOT_SQLITE_DATA" * 100)

            work = td / "work"
            accts = ios_find.locate_ios(fzip, workdir=work)
            self.assertEqual(len(accts), 1)
            self.assertEqual(accts[0]["timeline"], 2)
            self.assertFalse((work / "unzip" / "acctA" / "huge_video.mp4").exists())


class TestAndroidPrep(unittest.TestCase):
    def test_find_decryptor_from_source_tree(self):
        p = android_prep.find_decryptor()
        self.assertIsNotNone(p)
        self.assertTrue(p.exists())
        self.assertEqual(p.name, "kobackup_decrypt.py")

    def test_natural_sort_split_tars(self):
        with tempfile.TemporaryDirectory() as td:
            tar_dir = Path(td) / "com.tencent.mm_appDataTar"
            tar_dir.mkdir()
            for i in range(12):
                (tar_dir / ("com.tencent.mm%d.tar" % i)).write_bytes(b"x")
            ordered = android_prep._find_wechat_tars(Path(td))
            names = [p.name for p in ordered]
            self.assertEqual(names, ["com.tencent.mm%d.tar" % i for i in range(12)])

    def test_stream_multipart_tar_reassembly(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            raw_buf = io.BytesIO()
            payload = b"SQLite format 3\x00" + b"A" * 4096
            with tarfile.open(fileobj=raw_buf, mode="w") as tf:
                info = tarfile.TarInfo("apps/com.tencent.mm/MicroMsg/acct1/SnsMicroMsg.db")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            data = raw_buf.getvalue()
            # 拆成 11 个分卷，验证流式顺序拼接正确
            chunk_sz = max(1, len(data) // 11)
            parts = []
            for idx, off in enumerate(range(0, len(data), chunk_sz)):
                p = td / ("com.tencent.mm%d.tar" % idx)
                p.write_bytes(data[off:off + chunk_sz])
                parts.append(p)
            parts.sort(key=android_prep._natural_sort_key)

            extracted = None
            with android_prep._DecryptedTarStream(parts) as stream:
                with tarfile.open(fileobj=stream, mode="r|") as tf:
                    for m in tf:
                        if m.name.endswith("SnsMicroMsg.db"):
                            extracted = tf.extractfile(m).read()
            self.assertEqual(extracted, payload)

    @unittest.skipUnless(_AES is not None, "pycryptodome not installed")
    def test_decrypt_and_extract_strict_gcm_and_dash_password(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            bdir = td / "hisuite"
            tar_dir = bdir / "com.tencent.mm_appDataTar"
            tar_dir.mkdir(parents=True)

            # 构造有效 SnsMicroMsg.db 并打进 tar
            db_src = td / "SnsMicroMsg.db"
            con = sqlite3.connect(db_src)
            con.execute("CREATE TABLE SnsInfo (snsId INTEGER, userName TEXT, createTime INTEGER, content BLOB)")
            con.commit()
            con.close()
            db_bytes = db_src.read_bytes()

            raw_buf = io.BytesIO()
            with tarfile.open(fileobj=raw_buf, mode="w") as tf:
                info = tarfile.TarInfo("apps/com.tencent.mm/MicroMsg/acct9/SnsMicroMsg.db")
                info.size = len(db_bytes)
                tf.addfile(info, io.BytesIO(db_bytes))
            tar_bytes = raw_buf.getvalue()

            password = "-dash-password-123"
            salt = bytes(range(32))
            nonce = bytes(range(32, 48))
            key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 10000, dklen=32)

            # 拆成 11 个加密分卷，验证自然排序 + 仅解微信模块 + 严格 GCM 校验
            chunk_sz = max(1, len(tar_bytes) // 11)
            for idx, off in enumerate(range(0, len(tar_bytes), chunk_sz)):
                cipher = _AES.new(key, _AES.MODE_GCM, nonce=nonce)
                ct, tag = cipher.encrypt_and_digest(tar_bytes[off:off + chunk_sz])
                (tar_dir / ("com.tencent.mm%d.tar" % idx)).write_bytes(ct + tag)

            enc_hex = (salt + nonce).hex()
            (bdir / "info.xml").write_text(
                '<info encrypt_openssl Boolean="true">'
                '<row table="BackupFileModuleInfo">'
                '<col name="name" String="com.tencent.mm"/>'
                '<col name="encMsgV3" String="%s"/>'
                '</row></info>' % enc_hex,
                encoding="utf-8",
            )

            work = td / "work"
            out_db = android_prep.decrypt_and_extract(bdir, password, work)
            self.assertTrue(out_db.exists())
            self.assertEqual(out_db.read_bytes(), db_bytes)
            self.assertFalse((work / "dec").exists())

            # 错密码必须明确报错，而非静默成功
            with self.assertRaises(RuntimeError) as ctx:
                android_prep.decrypt_and_extract(bdir, "wrong-password", work)
            self.assertIn("密码", str(ctx.exception))


def _make_5aa5_container(meta, payload, password=None):
    import hashlib
    meta = dict(meta)
    meta.setdefault("length", len(payload))
    meta["md5"] = hashlib.sha256(payload).hexdigest()
    hdr = json.dumps(meta, ensure_ascii=False).encode("utf-8")
    if password:
        key = coloros_prep.derive_key(password)
        full = len(payload) - (len(payload) % 16)
        enc = (_AES.new(key, _AES.MODE_ECB).encrypt(payload[:full]) + payload[full:]) if full else payload
    else:
        enc = payload
    return b"5AA5" + ("%08d" % len(hdr)).encode("ascii") + hdr + enc


class TestColorosPrep(unittest.TestCase):
    def test_validate_backup_errors_and_detection(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ok, msg = coloros_prep.validate_backup(td / "missing")
            self.assertFalse(ok)
            self.assertIn("不是文件夹", msg)

            empty = td / "empty_cos"
            (empty / "App").mkdir(parents=True)
            (empty / "check.ini").write_text("[DATE]\n", encoding="utf-8")
            self.assertEqual(sns_db.detect_kind(empty), "coloros")
            ok, msg = coloros_prep.validate_backup(empty)
            self.assertFalse(ok)
            self.assertIn("没有找到应用数据容器", msg)

            no_wx = td / "no_wechat"
            (no_wx / "App").mkdir(parents=True)
            (no_wx / "App" / "c1").write_bytes(
                _make_5aa5_container(
                    {"packageName": "com.other.app", "path": "/data/user/0/com.other.app/a.txt", "name": "a.txt"},
                    b"hello",
                )
            )
            ok, msg = coloros_prep.validate_backup(no_wx)
            self.assertFalse(ok)
            self.assertIn("没有微信", msg)

            wx_no_sns = td / "wx_no_sns"
            (wx_no_sns / "App").mkdir(parents=True)
            (wx_no_sns / "App" / "c1").write_bytes(
                _make_5aa5_container(
                    {"packageName": "com.tencent.mm", "path": "/data/app/base.apk", "name": "base.apk"},
                    b"apkbytes",
                )
            )
            ok, msg = coloros_prep.validate_backup(wx_no_sns)
            self.assertFalse(ok)
            self.assertIn("SnsMicroMsg.db", msg)

    @unittest.skipUnless(_AES is not None, "pycryptodome not installed")
    def test_decrypt_loose_and_batch_zip_with_wal_and_clone_user(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # 构造启用 WAL 的主库（写入一条未 checkpoint 的动态，确保 WAL 被真实合并读取）
            src_db = td / "SnsMicroMsg.db"
            con = sqlite3.connect(src_db)
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA wal_autocheckpoint=0")
            con.execute("CREATE TABLE SnsInfo (snsId INTEGER, userName TEXT, createTime INTEGER, content BLOB)")
            m1 = _pb_bytes(5, _pb_bytes(4, b"https://mmsns.qpic.cn/mmsns/cos1/0"))
            content = (
                _pb_bytes(2, b"user_cos")
                + _pb_int(4, 1700000000)
                + _pb_bytes(5, "ColorOS测试".encode("utf-8"))
                + _pb_bytes(8, m1)
            )
            con.execute("INSERT INTO SnsInfo VALUES (101, 'user_cos', 1700000000, ?)", (content,))
            con.commit()
            wal_bytes = Path(str(src_db) + "-wal").read_bytes()
            db_bytes = src_db.read_bytes()
            con.close()
            self.assertGreater(len(wal_bytes), 0)

            # 构造非 16 字节对齐的批次 ZIP（包含 SnsMicroMsg.db-wal 与无关杂文件）
            zip_buf = io.BytesIO()
            with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(
                    "/data/user/0/com.tencent.mm/MicroMsg/acct_main/SnsMicroMsg.db-wal",
                    wal_bytes,
                )
                zf.writestr("/data/user/0/com.tencent.mm/cache/junk.bin", b"junk" * 17)
            zip_bytes = zip_buf.getvalue()
            # 故意确保尾部不是 16 的倍数（zip comment 兼容尾部字节）
            if len(zip_bytes) % 16 == 0:
                zip_buf = io.BytesIO()
                with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
                    zf.comment = b"tail!"
                    zf.writestr(
                        "/data/user/0/com.tencent.mm/MicroMsg/acct_main/SnsMicroMsg.db-wal",
                        wal_bytes,
                    )
                zip_bytes = zip_buf.getvalue()
            self.assertNotEqual(len(zip_bytes) % 16, 0)

            # 构造一个分身（userId=999）较小库，验证隔离且返回较大主库
            small_db = td / "small.db"
            con2 = sqlite3.connect(small_db)
            con2.execute("CREATE TABLE SnsInfo (snsId INTEGER, userName TEXT, createTime INTEGER, content BLOB)")
            con2.commit()
            con2.close()
            small_bytes = small_db.read_bytes()
            # 给主库补一条记录在 checkpoint 后让体积显著大于小库（或确认 db_bytes >= small_bytes）
            bdir = td / "2026-12-09_OnePlus13"
            app_dir = bdir / "App"
            app_dir.mkdir(parents=True)
            (bdir / "check.ini").write_text("[DATE]\n", encoding="utf-8")

            password = "-cos-密码-114514"
            # 主库（LOOSE 单文件）
            (app_dir / "uuid-main-db").write_bytes(
                _make_5aa5_container(
                    {
                        "packageName": "com.tencent.mm",
                        "name": "SnsMicroMsg.db",
                        "path": "/data/user/0/com.tencent.mm/MicroMsg/acct_main/SnsMicroMsg.db",
                        "userId": 0,
                    },
                    db_bytes,
                    password=password,
                )
            )
            # WAL（Batch ZIP）
            (app_dir / "uuid-wal-zip").write_bytes(
                _make_5aa5_container(
                    {
                        "packageName": "com.tencent.mm",
                        "name": "9_16_11.zip",
                        "path": "/data/9_16_11.zip",
                        "userId": 0,
                        "zipInfo": {
                            "fileList": [
                                "/data/user/0/com.tencent.mm/MicroMsg/acct_main/SnsMicroMsg.db-wal",
                                "/data/user/0/com.tencent.mm/cache/junk.bin",
                            ]
                        },
                    },
                    zip_bytes,
                    password=password,
                )
            )
            # 分身小库（userId=999）
            (app_dir / "uuid-clone-db").write_bytes(
                _make_5aa5_container(
                    {
                        "packageName": "com.tencent.mm",
                        "name": "SnsMicroMsg.db",
                        "path": "/data/user/999/com.tencent.mm/MicroMsg/acct_main/SnsMicroMsg.db",
                        "userId": 999,
                    },
                    small_bytes,
                    password=password,
                )
            )

            # 备份根目录与直接拖入 App 目录都应校验通过
            ok, msg = coloros_prep.validate_backup(bdir)
            self.assertTrue(ok, msg)
            ok_app, _ = coloros_prep.validate_backup(app_dir)
            self.assertTrue(ok_app)
            self.assertEqual(sns_db.detect_kind(bdir), "coloros")

            work = td / "work"
            out_db = coloros_prep.decrypt_and_extract(bdir, password, work)
            self.assertTrue(out_db.exists())
            self.assertFalse((work / "_cos_tmp").exists())
            # 两个账号隔离存放
            self.assertTrue((work / "sns" / "acct_main" / "SnsMicroMsg.db").exists())
            self.assertTrue((work / "sns" / "u999_acct_main" / "SnsMicroMsg.db").exists())
            # 确认 WAL 中的数据可被 scan_android 正确读出
            people = sns_db.scan_android(work / "sns" / "acct_main" / "SnsMicroMsg.db")
            self.assertIn("user_cos", people)
            self.assertEqual(people["user_cos"][0]["text"], "ColorOS测试")

            # 错密码与空密码必须明确报错
            with self.assertRaises(RuntimeError) as ctx:
                coloros_prep.decrypt_and_extract(bdir, "wrong-pw", work)
            self.assertIn("密码", str(ctx.exception))
            with self.assertRaises(RuntimeError) as ctx2:
                coloros_prep.decrypt_and_extract(bdir, "", work)
            self.assertIn("加密", str(ctx2.exception))

    def test_unencrypted_5aa5_container(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            src_db = td / "SnsMicroMsg.db"
            con = sqlite3.connect(src_db)
            con.execute("CREATE TABLE SnsInfo (snsId INTEGER, userName TEXT, createTime INTEGER, content BLOB)")
            con.commit()
            con.close()
            db_bytes = src_db.read_bytes()

            app_dir = td / "cos_plain" / "App"
            app_dir.mkdir(parents=True)
            (app_dir / "plain1").write_bytes(
                _make_5aa5_container(
                    {
                        "packageName": "com.tencent.mm",
                        "name": "SnsMicroMsg.db",
                        "path": "/data/user/0/com.tencent.mm/MicroMsg/acct_p/SnsMicroMsg.db",
                        "userId": 0,
                    },
                    db_bytes,
                    password=None,
                )
            )
            out_db = coloros_prep.decrypt_and_extract(td / "cos_plain", "", td / "work")
            self.assertEqual(out_db.read_bytes(), db_bytes)


class TestSnsDb(unittest.TestCase):
    def test_ios_merge_and_android_edge_cases_with_special_path(self):
        with tempfile.TemporaryDirectory() as td:
            special = Path(td) / "dir#1%test"
            special.mkdir()

            ios_db = special / "wc007_001.db"
            con = sqlite3.connect(ios_db)
            con.execute("CREATE TABLE MyWC_Timeline01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            con.execute("CREATE TABLE MyWC_DataItem01 (Id INTEGER PRIMARY KEY, Buffer BLOB)")
            url = b"https://shmmsns.qpic.cn/mmsns/abc_123-XYZ/0"
            media_buf = _pb_bytes(1, url) + _pb_bytes(4, b"tok123") + _pb_int(5, 1) + _pb_int(6, 99999)
            rich = (
                _pb_bytes(5, b"user_u1")
                + _pb_int(7, 1700000000)
                + _pb_bytes(23, "完整正文".encode("utf-8"))
                + _pb_bytes(99, media_buf)
            )
            sparse = _pb_bytes(5, b"user_u1") + _pb_int(7, 0) + _pb_bytes(23, b"")
            con.execute("INSERT INTO MyWC_Timeline01 VALUES (100, ?)", (rich,))
            con.execute("INSERT INTO MyWC_DataItem01 VALUES (100, ?)", (sparse,))
            con.commit()
            con.close()

            self.assertEqual(sns_db.detect_kind(ios_db), "ios_db")
            self.assertEqual(sns_db.detect_kind(special), "ios_backup")
            people = sns_db.scan_ios(ios_db)
            post = people["user_u1"][0]
            self.assertEqual(post["text"], "完整正文")
            self.assertGreater(post["time"].year, 2000)
            self.assertEqual(len(post["media"]), 1)
            self.assertEqual(post["media"][0]["url"], "https://shmmsns.qpic.cn/mmsns/abc_123-XYZ/0")

            and_db = special / "SnsMicroMsg.db"
            con = sqlite3.connect(and_db)
            con.execute("CREATE TABLE SnsInfo (snsId INTEGER, userName TEXT, createTime INTEGER, content BLOB)")
            short_media = _pb_bytes(4, b"http://mmsns.qpic.cn/mmsns/short1/0")
            f8 = _pb_bytes(5, short_media)
            self.assertLess(len(short_media), 200)
            content = (
                _pb_bytes(2, b"user_fallback")
                + _pb_int(4, 1700000000)
                + _pb_bytes(5, "短图".encode("utf-8"))
                + _pb_bytes(8, f8)
            )
            con.execute("INSERT INTO SnsInfo VALUES (42, NULL, 1700000000, ?)", (content,))
            con.commit()
            con.close()

            self.assertEqual(sns_db.detect_kind(and_db), "android_db")
            apeople = sns_db.scan_android(and_db)
            self.assertIn("user_fallback", apeople)
            self.assertEqual(len(apeople["user_fallback"][0]["media"]), 1)

    def test_protobuf_bounds_corrupt_ts_android_dedup_and_bounded_contact_search(self):
        # 超过 10 字节的畸形 varint 与截断 length-delimited 字段不应越界或抛错
        self.assertEqual(sns_db._parse(b"\x80" * 15), [])
        self.assertEqual(sns_db._parse(b"\x0a\x64abc"), [])

        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            and_db = td / "SnsMicroMsg.db"
            con = sqlite3.connect(and_db)
            con.execute("CREATE TABLE SnsInfo (snsId INTEGER, userName TEXT, createTime INTEGER, content BLOB)")
            m1 = _pb_bytes(5, _pb_bytes(4, b"https://mmsns.qpic.cn/mmsns/dup1/0"))
            c_bad_ts = _pb_bytes(2, b"u_dup") + _pb_int(4, 999999999999999) + _pb_bytes(5, b"hi") + _pb_bytes(8, m1)
            c_ok_ts = _pb_bytes(2, b"u_dup") + _pb_int(4, 1700000000) + _pb_bytes(5, b"hi longer") + _pb_bytes(8, m1)
            con.execute("INSERT INTO SnsInfo VALUES (777, 'u_dup', 0, ?)", (c_bad_ts,))
            con.execute("INSERT INTO SnsInfo VALUES (777, 'u_dup', 1700000000, ?)", (c_ok_ts,))
            con.commit()
            con.close()

            people = sns_db.scan_android(and_db)
            self.assertEqual(len(people["u_dup"]), 1)
            self.assertEqual(people["u_dup"][0]["text"], "hi longer")
            self.assertGreater(people["u_dup"][0]["time"].year, 2000)

            # 有界查找：深层无关目录中的 WCDB_Contact.sqlite 不应被全盘递归命中
            deep_contact = td / "unrelated" / "nested" / "WCDB_Contact.sqlite"
            deep_contact.parent.mkdir(parents=True)
            deep_contact.write_bytes(b"placeholder")
            isolated_db = td / "dirA" / "wc005_008.db"
            isolated_db.parent.mkdir(parents=True)
            isolated_db.write_bytes(b"placeholder")
            self.assertIsNone(sns_db.find_ios_contact_db(isolated_db))

            # 标准兄弟 DB/ 目录应当命中
            good_contact = td / "acct" / "DB" / "WCDB_Contact.sqlite"
            good_contact.parent.mkdir(parents=True)
            good_contact.write_bytes(b"placeholder")
            good_db = td / "acct" / "wc" / "wc005_008.db"
            good_db.parent.mkdir(parents=True)
            good_db.write_bytes(b"placeholder")
            self.assertEqual(sns_db.find_ios_contact_db(good_db), good_contact.resolve())


class TestDownloader(unittest.TestCase):
    def test_retry_atomic_manifest_and_cross_run_dedup(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            out.mkdir()
            fail_p = out / "_failures.txt"
            fail_p.write_text("stale", encoding="utf-8")

            jpg = b"\xff\xd8\xff\xe0" + b"0" * 32
            calls = [0]
            orig_fetch = downloader._fetch
            orig_gap = downloader.MIN_GAP
            orig_jitter = downloader.JITTER
            downloader.MIN_GAP = 0.0
            downloader.JITTER = 0.0

            def fake_fetch(url, timeout=30):
                calls[0] += 1
                if calls[0] == 1:
                    raise TimeoutError("transient")
                return jpg, ""

            downloader._fetch = fake_fetch
            try:
                posts = [{
                    "snsId": "1",
                    "time": dt.datetime(2025, 6, 1, 12, 0, tzinfo=sns_db.TZ),
                    "text": "测试",
                    "media": [{"url": "https://mmsns.qpic.cn/mmsns/abc/0", "token": "", "key": "", "enc": False}],
                }]
                r = downloader.download_person(posts, out)
                self.assertEqual(r["ok"], 1)
                self.assertEqual(r["fail"], 0)
                self.assertEqual(calls[0], 2)
                self.assertFalse(fail_p.exists())
                man = json.loads((out / "_manifest.json").read_text(encoding="utf-8"))
                self.assertIn("md5", man["1_1"])
                self.assertFalse((out / "_manifest.json.tmp").exists())

                posts.append({
                    "snsId": "2",
                    "time": dt.datetime(2025, 6, 2, 12, 0, tzinfo=sns_db.TZ),
                    "text": "测试2",
                    "media": [{"url": "https://mmsns.qpic.cn/mmsns/def/0", "token": "", "key": "", "enc": False}],
                })
                r2 = downloader.download_person(posts, out)
                self.assertEqual(r2["skip"], 2)
                self.assertEqual(r2["ok"], 0)
            finally:
                downloader._fetch = orig_fetch
                downloader.MIN_GAP = orig_gap
                downloader.JITTER = orig_jitter

    def test_deleted_file_redownloads_instead_of_dup_skip(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            jpg = b"\xff\xd8\xff\xe0" + b"1" * 32
            orig_fetch = downloader._fetch
            orig_gap = downloader.MIN_GAP
            orig_jitter = downloader.JITTER
            downloader.MIN_GAP = 0.0
            downloader.JITTER = 0.0
            downloader._fetch = lambda url, timeout=30: (jpg, "")
            try:
                posts = [{
                    "snsId": "10",
                    "time": dt.datetime(2025, 6, 1, 12, 0, tzinfo=sns_db.TZ),
                    "text": "恢复测试",
                    "media": [{"url": "https://mmsns.qpic.cn/mmsns/r1/0", "token": "", "key": "", "enc": False}],
                }]
                r1 = downloader.download_person(posts, out)
                self.assertEqual(r1["ok"], 1)
                man = json.loads((out / "_manifest.json").read_text(encoding="utf-8"))
                saved = out / man["10_1"]["file"]
                self.assertTrue(saved.exists())

                # 用户手动删除图片后重跑，应当重新下载并写回磁盘
                saved.unlink()
                r2 = downloader.download_person(posts, out)
                self.assertEqual(r2["ok"], 1)
                self.assertEqual(r2["skip"], 0)
                self.assertTrue(saved.exists())
            finally:
                downloader._fetch = orig_fetch
                downloader.MIN_GAP = orig_gap
                downloader.JITTER = orig_jitter

    def test_public_image_prefers_original_url_over_thumb(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            jpg = b"\xff\xd8\xff\xe0" + b"2" * 32
            requested = []
            orig_fetch = downloader._fetch
            orig_gap = downloader.MIN_GAP
            orig_jitter = downloader.JITTER
            downloader.MIN_GAP = 0.0
            downloader.JITTER = 0.0

            def fake_fetch(url, timeout=30):
                requested.append(url)
                return jpg, ""

            downloader._fetch = fake_fetch
            try:
                posts = [{
                    "snsId": "20",
                    "time": dt.datetime(2025, 6, 3, 12, 0, tzinfo=sns_db.TZ),
                    "text": "原图优先",
                    "media": [{
                        "url": "https://mmsns.qpic.cn/mmsns/orig1/0?wx_fmt=jpeg",
                        "url_thumb": "https://mmsns.qpic.cn/mmsns/orig1/1508",
                        "token": "tok99",
                        "key": "",
                        "enc": False,
                    }],
                }]
                r = downloader.download_person(posts, out)
                self.assertEqual(r["ok"], 1)
                self.assertEqual(
                    requested[0],
                    "https://mmsns.qpic.cn/mmsns/orig1/0?wx_fmt=jpeg&token=tok99&idx=1",
                )
            finally:
                downloader._fetch = orig_fetch
                downloader.MIN_GAP = orig_gap
                downloader.JITTER = orig_jitter

    def test_interrupt_saves_manifest_real_error_reason_and_csv_crlf(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "out"
            out.mkdir()
            fail_p = out / "_failures.txt"
            fail_p.write_text("prev_fail", encoding="utf-8")

            jpg = b"\xff\xd8\xff\xe0" + b"3" * 32
            calls = []
            orig_fetch = downloader._fetch
            orig_gap = downloader.MIN_GAP
            orig_jitter = downloader.JITTER
            downloader.MIN_GAP = 0.0
            downloader.JITTER = 0.0

            # 1) 中途 KeyboardInterrupt 仍保留已完成 manifest，且不误删旧失败记录
            def interrupt_fetch(url, timeout=30):
                calls.append(url)
                if len(calls) == 1:
                    return jpg, ""
                raise KeyboardInterrupt()

            downloader._fetch = interrupt_fetch
            posts = [
                {
                    "snsId": "30",
                    "time": dt.datetime(2025, 6, 4, 12, 0, tzinfo=sns_db.TZ),
                    "text": '含"引号",逗号\r\n与换行',
                    "media": [{"url": "https://mmsns.qpic.cn/mmsns/i1/0", "token": "", "key": "", "enc": False}],
                },
                {
                    "snsId": "31",
                    "time": dt.datetime(2025, 6, 5, 12, 0, tzinfo=sns_db.TZ),
                    "text": "第二条",
                    "media": [{"url": "https://mmsns.qpic.cn/mmsns/i2/0", "token": "", "key": "", "enc": False}],
                },
            ]
            try:
                with self.assertRaises(KeyboardInterrupt):
                    downloader.download_person(posts, out)
                man = json.loads((out / "_manifest.json").read_text(encoding="utf-8"))
                self.assertIn("30_1", man)
                self.assertTrue(fail_p.exists())
                with (out / "_list.csv").open("r", encoding="utf-8-sig", newline="") as f:
                    rows = list(csv.reader(f))
                self.assertEqual(len(rows), 3)
                self.assertEqual(rows[1][1], '含"引号",逗号 与换行')

                # 2) 非图片 200 响应不盲目重试 4 次；HTTP 404 记录真实错误码
                not_img_calls = [0]

                def bad_fetch(url, timeout=30):
                    if "notimg" in url:
                        not_img_calls[0] += 1
                        return b"<html>not an image</html>", ""
                    raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

                downloader._fetch = bad_fetch
                posts_fail = [
                    {
                        "snsId": "40",
                        "time": dt.datetime(2025, 6, 6, 12, 0, tzinfo=sns_db.TZ),
                        "text": "非图",
                        "media": [{"url": "https://mmsns.qpic.cn/mmsns/notimg/0", "token": "", "key": "", "enc": False}],
                    },
                    {
                        "snsId": "41",
                        "time": dt.datetime(2025, 6, 7, 12, 0, tzinfo=sns_db.TZ),
                        "text": "404图",
                        "media": [{"url": "https://mmsns.qpic.cn/mmsns/gone/0", "token": "", "key": "", "enc": False}],
                    },
                ]
                out2 = Path(td) / "out2"
                r = downloader.download_person(posts_fail, out2)
                self.assertEqual(r["fail"], 2)
                self.assertEqual(not_img_calls[0], 1)
                ftxt = (out2 / "_failures.txt").read_text(encoding="utf-8")
                self.assertIn("not-image", ftxt)
                self.assertIn("http-404", ftxt)
            finally:
                downloader._fetch = orig_fetch
                downloader.MIN_GAP = orig_gap
                downloader.JITTER = orig_jitter


class TestBuild(unittest.TestCase):
    def test_verify_file_checks_sha256_and_zip(self):
        with tempfile.TemporaryDirectory() as td:
            zp = Path(td) / "sample.zip"
            with zipfile.ZipFile(zp, "w") as zf:
                zf.writestr("a.txt", "hello")
            good_sha = build_mod.sha256(zp)
            ok, _ = build_mod._verify_file(zp, expected_sha256=good_sha, verify_zip=True)
            self.assertTrue(ok)
            ok_bad_sha, _ = build_mod._verify_file(zp, expected_sha256="0" * 64, verify_zip=True)
            self.assertFalse(ok_bad_sha)
            corrupt = Path(td) / "bad.zip"
            corrupt.write_bytes(b"not a zip")
            ok_bad_zip, _ = build_mod._verify_file(corrupt, verify_zip=True)
            self.assertFalse(ok_bad_zip)


if __name__ == "__main__":
    unittest.main()
