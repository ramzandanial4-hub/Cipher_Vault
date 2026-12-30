"""Automated tests. Run with:  python manage.py test"""
import io
import os
import re
import shutil
import tempfile
from pathlib import Path

from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client, SimpleTestCase, TestCase, override_settings
from PIL import Image

from . import crypto
from .models import ActivityLog, EncryptedFile, EncryptionKeyMetadata, UploadedFile, User

PASSWORD = "Str0ng-Pass!2026"
SCRIPT = {"HTTP_X_REQUESTED_WITH": "fetch"}  # how app.js sends requests


def make_image(image_format):
    output = io.BytesIO()
    Image.new("RGB", (40, 30), (30, 90, 200)).save(output, format=image_format)
    return output.getvalue()


# ================= Encryption only (no database) =================

def encrypt(data, key):
    output = io.BytesIO()
    crypto.encrypt_stream(io.BytesIO(data), output, key)
    return output.getvalue()


def decrypt(data, key):
    output = io.BytesIO()
    crypto.decrypt_stream(io.BytesIO(data), output, key)
    return output.getvalue()


class CryptoTests(SimpleTestCase):
    def test_keys_are_256_bits_and_random(self):
        self.assertEqual(len(crypto.generate_key()), 32)
        self.assertNotEqual(crypto.generate_key(), crypto.generate_key())
        key = crypto.generate_key()
        self.assertEqual(crypto.text_to_key(crypto.key_to_text(key)), key)

    def test_round_trip_for_different_sizes(self):
        key = crypto.generate_key()
        for size in (0, 1, 16, 17, crypto.CHUNK_SIZE, crypto.CHUNK_SIZE + 1, 3_000_000):
            data = os.urandom(size)
            self.assertEqual(decrypt(encrypt(data, key), key), data, f"size {size}")

    def test_output_hides_data_and_nonce_is_new_each_time(self):
        key = crypto.generate_key()
        first, second = encrypt(b"TOP SECRET " * 50, key), encrypt(b"TOP SECRET " * 50, key)
        self.assertNotIn(b"TOP SECRET", first)
        self.assertNotEqual(first[4:16], second[4:16])

    def test_wrong_key_gives_no_output(self):
        encrypted = encrypt(b"secret" * 1000, crypto.generate_key())
        output = io.BytesIO()
        with self.assertRaises(crypto.DecryptionError):
            crypto.decrypt_stream(io.BytesIO(encrypted), output, crypto.generate_key())
        self.assertEqual(output.getvalue(), b"")

    def test_modified_or_cut_data_fails(self):
        key = crypto.generate_key()
        encrypted = encrypt(b"important contract" * 50, key)
        for position in (0, 5, 20, len(encrypted) - 1):
            damaged = bytearray(encrypted)
            damaged[position] ^= 1  # flip one bit
            with self.assertRaises(crypto.DecryptionError):
                decrypt(bytes(damaged), key)
        for length in (0, 10, len(encrypted) - 1):
            with self.assertRaises(crypto.DecryptionError):
                decrypt(encrypted[:length], key)


# ================= The website =================

class BaseTest(TestCase):
    def setUp(self):
        cache.clear()  # reset rate limits
        self.storage = tempfile.mkdtemp()
        self.override = override_settings(STORAGE_DIR=Path(self.storage))
        self.override.enable()
        self.alice = User.objects.create_user("alice", "alice@example.com", PASSWORD)
        self.bob = User.objects.create_user("bob", "bob@example.com", PASSWORD)
        self.login("alice")

    def tearDown(self):
        self.override.disable()
        shutil.rmtree(self.storage, ignore_errors=True)

    def login(self, username, client=None):
        client = client or self.client
        client.logout()
        response = client.post("/login/", {"username": username, "password": PASSWORD})
        self.assertEqual(response.status_code, 302)

    def upload(self, name="notes.txt", data=b"my confidential notes"):
        response = self.client.post("/upload/", {"file": SimpleUploadedFile(name, data)}, **SCRIPT)
        return response

    def upload_file(self, name="notes.txt", data=b"my confidential notes"):
        self.assertEqual(self.upload(name, data).status_code, 200)
        return UploadedFile.objects.latest("uploaded_at")

    def new_key(self):
        return self.client.post("/keys/", **SCRIPT).json()["key"]

    def upload_and_encrypt(self, name="notes.txt", data=b"my confidential notes"):
        record, key = self.upload_file(name, data), self.new_key()
        self.client.post(f"/encrypt/{record.id}/", {"key": key, "delete_original": "on"})
        record.refresh_from_db()
        self.assertEqual(record.status, "encrypted")
        return record, key

    def decrypt(self, record, key, prefix="/decrypt/"):
        return self.client.post(f"{prefix}{record.id}/", {"key": key}, **SCRIPT)

    def send_enc(self, data, key, name="notes.txt.enc", url="/decrypt/upload/"):
        upload = SimpleUploadedFile(name, data, content_type="application/octet-stream")
        return self.client.post(url, {"file": upload, "key": key}, **SCRIPT)

    def download(self, record):
        return b"".join(self.client.get(f"/download/{record.id}/").streaming_content)

    def encrypted_path(self, record):
        return Path(self.storage) / EncryptedFile.objects.get(file=record).storage_path

    def body(self, response):
        return b"".join(response.streaming_content)


class AccountTests(BaseTest):
    def register(self, **changes):
        data = {"username": "carol", "email": "carol@example.com", "password": PASSWORD, "confirm": PASSWORD}
        return Client().post("/register/", {**data, **changes})

    def test_register_and_password_is_hashed(self):
        self.assertEqual(self.register().status_code, 302)
        self.assertTrue(User.objects.get(username="carol").password.startswith("pbkdf2_"))
        self.login("carol")

    def test_bad_registrations_are_rejected(self):
        bad = [
            {"password": "123", "confirm": "123"}, {"password": "password123", "confirm": "password123"},
            {"password": "carolcar", "confirm": "carolcar"}, {"confirm": "different"},
            {"email": "ALICE@example.com"}, {"email": "not-an-email"}, {"username": "alice"},
            {"username": "bad name!"},
        ]
        for changes in bad:
            self.assertEqual(self.register(**changes).status_code, 200, changes)
        self.assertEqual(User.objects.count(), 2)

    def test_failed_login_is_logged_without_password(self):
        response = Client().post("/login/", {"username": "alice", "password": "wrong-secret"})
        self.assertContains(response, "Invalid username or password.")
        log = ActivityLog.objects.get(activity="LOGIN", status="failed")
        self.assertEqual(log.user, self.alice)
        self.assertNotIn("wrong-secret", log.details)

    def test_pages_require_login(self):
        self.client.logout()
        for url in ("/", "/upload/", "/encrypt/", "/decrypt/", "/keys/", "/logs/", "/profile/"):
            self.assertRedirects(self.client.get(url), "/login/", fetch_redirect_response=False)
        self.assertEqual(self.client.post("/decrypt/upload/", **SCRIPT).status_code, 401)
        self.assertTrue(ActivityLog.objects.filter(activity="UNAUTHORIZED_ACCESS").exists())

    def test_login_is_rate_limited(self):
        cache.clear()
        client = Client()
        codes = [client.post("/login/", {"username": "alice", "password": "x"}).status_code for _ in range(12)]
        self.assertEqual(codes[-1], 429)

    def test_logout(self):
        old_cookie = self.client.cookies["sessionid"].value
        self.client.post("/logout/")
        stolen = Client()
        stolen.cookies["sessionid"] = old_cookie
        self.assertEqual(stolen.get("/profile/").status_code, 302)  # old session is dead

    def test_password_change_signs_out_other_sessions(self):
        other = Client()
        self.login("alice", other)
        new = "An0ther-Secret!77"
        self.client.post("/profile/", {"old_password": "wrong", "new_password": new})
        self.assertEqual(other.get("/profile/").status_code, 200)
        self.client.post("/profile/", {"old_password": PASSWORD, "new_password": new})
        self.assertEqual(self.client.get("/profile/").status_code, 200)
        self.assertEqual(other.get("/profile/").status_code, 302)

    def test_forms_are_protected_against_csrf(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.alice)
        for url in ("/keys/", "/logout/", "/upload/", "/decrypt/upload/", "/profile/"):
            self.assertEqual(client.post(url).status_code, 403, url)
        self.assertEqual(EncryptionKeyMetadata.objects.count(), 0)

    def test_unknown_host_is_rejected(self):
        self.assertEqual(self.client.get("/", HTTP_HOST="evil.example").status_code, 400)


class InputLimitTests(BaseTest):
    def test_username_is_trimmed_and_long_values_rejected(self):
        client = Client()
        self.assertEqual(client.post("/login/", {"username": " alice ", "password": PASSWORD}).status_code, 302)
        long_password = "aB3!" * 32  # exactly 128 characters
        self.bob.set_password(long_password)
        self.bob.save()
        response = Client().post("/login/", {"username": "bob", "password": long_password + "junk"})
        self.assertEqual(response.status_code, 200)
        email = "a" * 60 + "@" + ".".join(["b" * 60] * 4) + ".com"
        data = {"username": "dan", "email": email, "password": PASSWORD, "confirm": PASSWORD}
        self.assertContains(Client().post("/register/", data), "too long")

    def test_oversized_request_is_logged(self):
        with override_settings(MAX_UPLOAD_SIZE=10):
            self.assertEqual(self.upload(data=b"x" * 2_000_000).status_code, 413)
        self.assertTrue(ActivityLog.objects.filter(activity="FILE_UPLOAD", status="failed").exists())


class FileTests(BaseTest):
    def test_all_pages_open(self):
        record, _ = self.upload_and_encrypt("photo.png", make_image("PNG"))
        self.upload_file()
        for url in ("/", "/upload/", "/encrypt/", f"/encrypt/?done={record.id}", "/decrypt/",
                    f"/decrypt/?file={record.id}", "/keys/", "/logs/?status=success&page=1", "/profile/"):
            self.assertEqual(self.client.get(url).status_code, 200, url)
        self.assertEqual(self.client.get("/static/app.js").status_code, 200)
        self.assertIn(self.client.get("/static/../db.sqlite3").status_code, (400, 404))
        self.assertEqual(self.client.get("/").headers["X-Frame-Options"], "DENY")

    def test_upload_and_validation(self):
        record = self.upload_file()
        self.assertEqual((record.file_type, record.size), ("txt", 21))
        for name, data in (("virus.exe", b"MZ"), ("fake.pdf", b"not a pdf"), ("empty.txt", b""),
                           ("a.txt.enc", b"SFE1")):
            self.assertEqual(self.upload(name, data).status_code, 400, name)
        with override_settings(MAX_UPLOAD_SIZE=10):
            self.assertEqual(self.upload(data=b"x" * 100).status_code, 400)
        with override_settings(MAX_UPLOAD_SIZE=10):
            self.assertEqual(self.upload(data=b"x" * 2_000_000).status_code, 413)

    def test_path_traversal_name_is_cleaned(self):
        record = self.upload_file("..\\..\\evil.txt")
        self.assertEqual(record.original_name, "evil.txt")
        self.assertNotIn("evil", record.storage_path)

    def test_encrypt_then_decrypt_gives_identical_bytes(self):
        data = bytes(range(256)) * 2000
        record, key = self.upload_and_encrypt("data.csv", data)
        self.assertEqual(record.storage_path, "")
        self.assertEqual(list(Path(self.storage).glob("originals/*/*")), [])  # plaintext removed
        self.assertNotIn(data[:256], self.encrypted_path(record).read_bytes())
        response = self.decrypt(record, key)
        self.assertEqual(self.body(response), data)
        self.assertEqual(response["Cache-Control"], "no-store")

    def test_keep_original_and_no_double_encryption(self):
        record, key = self.upload_file(), self.new_key()
        self.client.post(f"/encrypt/{record.id}/", {"key": key})  # box not ticked
        record.refresh_from_db()
        self.assertTrue(record.storage_path)
        self.client.post(f"/encrypt/{record.id}/", {"key": key})
        self.assertEqual(EncryptedFile.objects.count(), 1)

    def test_invalid_key_does_not_encrypt(self):
        record = self.upload_file()
        self.client.post(f"/encrypt/{record.id}/", {"key": "short"})
        self.assertEqual(EncryptedFile.objects.count(), 0)

    def test_raw_key_is_never_stored(self):
        record, key = self.upload_and_encrypt()
        self.decrypt(record, key)
        rows = [list(m.objects.values()) for m in (EncryptionKeyMetadata, ActivityLog, EncryptedFile)]
        self.assertNotIn(key, str(rows))

    def test_wrong_key_and_modified_file(self):
        record, key = self.upload_and_encrypt()
        response = self.decrypt(record, self.new_key())
        self.assertEqual(response.json()["error"], "Incorrect key for this file.")
        self.assertEqual(self.decrypt(record, "not-a-key").status_code, 400)
        path = self.encrypted_path(record)
        data = bytearray(path.read_bytes())
        data[20] ^= 255
        path.write_bytes(bytes(data))
        response = self.decrypt(record, key)
        self.assertIn("modified", response.json()["error"])
        self.assertEqual(ActivityLog.objects.filter(activity="FILE_DECRYPT", status="failed").count(), 3)

    def test_download_and_delete(self):
        record, _ = self.upload_and_encrypt()
        self.assertTrue(self.download(record).startswith(b"SFE1"))
        path = self.encrypted_path(record)
        self.client.post(f"/delete/{record.id}/", {"back": "decrypt"})
        self.assertFalse(path.exists())
        self.assertEqual(UploadedFile.objects.count(), 0)

    def test_get_request_cannot_delete(self):
        record = self.upload_file()
        self.assertEqual(self.client.get(f"/delete/{record.id}/").status_code, 405)

    def test_other_users_cannot_access(self):
        record, key = self.upload_and_encrypt()
        encrypted = self.download(record)
        key_record = EncryptionKeyMetadata.objects.get()
        self.login("bob")
        self.assertNotContains(self.client.get("/upload/"), "notes.txt")
        self.assertEqual(self.decrypt(record, key).status_code, 404)
        self.assertEqual(self.client.post(f"/encrypt/{record.id}/", {"key": key}).status_code, 404)
        self.assertEqual(self.client.get(f"/download/{record.id}/").status_code, 404)
        self.assertEqual(self.client.post(f"/delete/{record.id}/").status_code, 404)
        self.assertEqual(self.client.post(f"/keys/{key_record.id}/delete/").status_code, 404)
        self.assertEqual(self.client.post(f"/keys/{key_record.id}/rename/", {"label": "x"}).status_code, 404)
        self.assertEqual(self.send_enc(encrypted, key).status_code, 403)
        self.assertEqual(ActivityLog.objects.filter(user=self.bob, activity="UNAUTHORIZED_ACCESS").count(), 7)
        self.assertTrue(UploadedFile.objects.filter(id=record.id).exists())

    def test_logs_and_dashboard(self):
        record, key = self.upload_and_encrypt()
        self.decrypt(record, key)
        done = set(ActivityLog.objects.filter(user=self.alice).values_list("activity", flat=True))
        self.assertTrue({"LOGIN", "FILE_UPLOAD", "KEY_GENERATE", "FILE_ENCRYPT", "FILE_DECRYPT", "FILE_DOWNLOAD"} <= done)
        self.assertEqual([s[1] for s in self.client.get("/").context["stats"]], [1, 1, 1, 0])
        filtered = self.client.get("/logs/?activity=FILE_ENCRYPT").context["page"]
        self.assertEqual([log.activity for log in filtered], ["FILE_ENCRYPT"])
        self.login("bob")
        page = self.client.get("/logs/").context["page"]
        self.assertEqual({log.user_id for log in page}, {self.bob.id})


class KeyTests(BaseTest):
    def test_generate_rename_delete(self):
        response = self.client.post("/keys/", {"label": "Mine"})
        key = response.context["new_key"]
        self.assertEqual(response["Cache-Control"], "no-store")
        self.assertTrue(re.fullmatch(r"[A-Za-z0-9+/]{43}=", key))
        self.assertNotContains(self.client.get("/keys/"), key)  # shown only once
        record = EncryptionKeyMetadata.objects.get()
        self.assertEqual(record.label, "Mine")
        self.client.post(f"/keys/{record.id}/rename/", {"label": "Renamed"})
        record.refresh_from_db()
        self.assertEqual(record.label, "Renamed")
        self.client.post(f"/keys/{record.id}/delete/")
        self.assertEqual(EncryptionKeyMetadata.objects.count(), 0)

    def test_key_in_use_cannot_be_deleted(self):
        self.upload_and_encrypt()
        record = EncryptionKeyMetadata.objects.get()
        self.client.post(f"/keys/{record.id}/delete/")
        self.assertEqual(EncryptionKeyMetadata.objects.count(), 1)

    def test_user_with_encrypted_files_can_be_removed(self):
        self.upload_and_encrypt()
        self.alice.delete()
        self.assertEqual(UploadedFile.objects.count(), 0)


class ImageTests(BaseTest):
    """Images use the normal file pages."""

    def test_all_formats_are_identical_after_decryption(self):
        for extension, image_format in (("png", "PNG"), ("jpg", "JPEG"), ("bmp", "BMP"), ("webp", "WEBP")):
            data = make_image(image_format)
            record, key = self.upload_and_encrypt(f"photo.{extension}", data)
            self.assertTrue(record.is_image)
            with self.assertRaises(Exception):
                Image.open(io.BytesIO(self.encrypted_path(record).read_bytes()))  # not viewable
            response = self.decrypt(record, key)
            self.assertTrue(response["Content-Type"].startswith("image/"))
            self.assertEqual(self.body(response), data)
            response = self.send_enc(self.download(record), key, "x.enc")
            self.assertEqual(self.body(response), data)
            self.assertEqual(response["X-File-Name"], f"photo.{extension}")
        self.assertEqual(self.client.get("/").context["stats"][3][1], 4)

    def test_fake_images_rejected(self):
        for name, data in (("a.png", b"hello"), ("a.png", make_image("JPEG")), ("a.bmp", b"BM not an image")):
            self.assertEqual(self.upload(name, data).status_code, 400, name)
        self.assertEqual(UploadedFile.objects.count(), 0)

    def test_image_pages_are_gone(self):
        for url in ("/images/encrypt/", "/images/decrypt/", "/images/decrypt/upload/"):
            self.assertEqual(self.client.get(url).status_code, 404, url)
        self.assertNotContains(self.client.get("/"), "Image Encryption")


class UploadedEncFileTests(BaseTest):
    def test_round_trip_for_each_file_type(self):
        samples = {
            "document.pdf": b"%PDF-1.4 " + bytes(range(256)) * 500,
            "report.docx": b"PK\x03\x04" + bytes(range(256)) * 300,
            "notes.txt": b"line of text\n" * 1000,
            "photo.jpg": make_image("JPEG"),
            "picture.png": make_image("PNG"),
        }
        for name, data in samples.items():
            record, key = self.upload_and_encrypt(name, data)
            response = self.send_enc(self.download(record), key, "renamed.bin")
            self.assertEqual(self.body(response), data, name)
            self.assertEqual(response["X-File-Name"], name)
            self.assertEqual(response["X-Original-Verified"], "yes")
        self.assertEqual(UploadedFile.objects.count(), 5)  # decryption uploads are not stored

    def test_works_after_file_was_deleted(self):
        record, key = self.upload_and_encrypt()
        encrypted = self.download(record)
        self.client.post(f"/delete/{record.id}/")
        response = self.send_enc(encrypted, key, "notes.txt (1).enc")
        self.assertEqual((response["X-File-Name"], response["X-Original-Verified"]), ("notes.txt", "no"))
        self.assertEqual(self.body(response), b"my confidential notes")
        self.assertEqual(self.send_enc(encrypted, self.new_key()).status_code, 400)

    def test_wrong_key_and_bad_files(self):
        record, key = self.upload_and_encrypt()
        encrypted = self.download(record)
        self.assertEqual(self.send_enc(encrypted, self.new_key()).json()["error"], "Incorrect key for this file.")
        flip = lambda i: encrypted[:i] + bytes([encrypted[i] ^ 1]) + encrypted[i + 1:]
        cache.clear()
        for data in (flip(0), flip(6), flip(20), flip(len(encrypted) - 1), encrypted[:-5],
                     encrypted[:10], encrypted + b"x", b"%PDF not encrypted", b""):
            response = self.send_enc(data, key)
            self.assertEqual(response.status_code, 400)
            self.assertIn("error", response.json())
        self.assertEqual(list(Path(self.storage).glob("temp/*")), [])

    def test_size_limit_allows_encryption_overhead(self):
        with override_settings(MAX_UPLOAD_SIZE=100):
            record, key = self.upload_and_encrypt("a.txt", b"x" * 100)
            encrypted = self.download(record)
            self.assertEqual(self.send_enc(encrypted, key).status_code, 200)
            self.assertEqual(self.send_enc(encrypted + b"y", key).status_code, 400)
