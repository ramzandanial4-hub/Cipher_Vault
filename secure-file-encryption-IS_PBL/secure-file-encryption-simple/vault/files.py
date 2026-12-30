"""File handling: validation, secure storage, encryption, decryption and deletion."""
import hashlib
import os
import re
import tempfile
import uuid
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone
from PIL import Image

from . import crypto
from .models import EncryptedFile, EncryptionKeyMetadata, UploadedFile

IMAGE_FORMATS = {"png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "bmp": "BMP", "webp": "WEBP"}
ALLOWED_EXTENSIONS = ["pdf", "docx", "txt", "xlsx", "pptx", "zip", "csv", "json", "md", *IMAGE_FORMATS]
# The first bytes ("magic numbers") that these file types must start with.
SIGNATURES = {
    "pdf": b"%PDF", "zip": b"PK", "docx": b"PK", "xlsx": b"PK", "pptx": b"PK",
    "png": b"\x89PNG\r\n\x1a\n", "jpg": b"\xff\xd8\xff", "jpeg": b"\xff\xd8\xff",
    "bmp": b"BM", "webp": b"RIFF",
}


def extension_of(name):
    return os.path.splitext(name)[1].lower().lstrip(".")


def clean_filename(name):
    """Remove folder parts and unusual characters (protects against path traversal)."""
    name = os.path.basename(str(name).replace("\\", "/"))
    name = "".join(c for c in name if c.isprintable() and c not in '<>:"/\\|?*').strip(" .")
    if len(name) > 200:
        stem, ext = os.path.splitext(name)
        name = stem[: 200 - len(ext)] + ext
    return name or "file"


def full_path(relative_path):
    """Turn a stored reference into a real path and make sure it stays inside storage."""
    root = Path(settings.STORAGE_DIR).resolve()
    path = (root / relative_path).resolve()
    if root not in path.parents:
        raise ValidationError("Invalid storage reference.")
    return path


def new_storage_path(folder, user, extension):
    """The name on disk is random: the user's filename is never used as a path."""
    relative = f"{folder}/{user.id}/{uuid.uuid4().hex}.{extension}"
    full_path(relative).parent.mkdir(parents=True, exist_ok=True)
    return relative


def remove_file(relative_path):
    if relative_path:
        full_path(relative_path).unlink(missing_ok=True)


def check_image(upload, extension):
    """Make sure the upload really is an image of the type its extension says."""
    try:
        upload.seek(0)
        with Image.open(upload) as image:
            actual = image.format
            image.verify()
    except Exception:
        raise ValidationError("The file is not a valid image.") from None
    finally:
        upload.seek(0)
    if actual == "MPO":  # some cameras use this variant of JPEG
        actual = "JPEG"
    if actual != IMAGE_FORMATS[extension]:
        raise ValidationError(f"The image content does not match the .{extension} extension.")


def save_upload(user, upload):
    """Validate an uploaded file, store it privately and create its database record."""
    name = clean_filename(upload.name)
    extension = extension_of(name)
    limit = settings.MAX_UPLOAD_SIZE

    if extension == "enc":
        raise ValidationError("This file is already encrypted. To open it, use the File Decryption page.")
    if extension not in ALLOWED_EXTENSIONS:
        raise ValidationError(f"File type not permitted. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}.")
    if upload.size == 0:
        raise ValidationError("The file is empty.")
    if upload.size > limit:
        raise ValidationError(f"File is too large. Maximum size is {limit // 1048576} MB.")

    upload.seek(0)
    if not upload.read(8).startswith(SIGNATURES.get(extension, b"")):
        raise ValidationError(f"The file content does not match the .{extension} extension.")
    if extension in IMAGE_FORMATS:
        check_image(upload, extension)

    relative = new_storage_path("originals", user, "bin")
    digest = hashlib.sha256()
    upload.seek(0)
    with open(full_path(relative), "wb") as output:
        for chunk in upload.chunks():
            digest.update(chunk)
            output.write(chunk)

    return UploadedFile.objects.create(
        user=user, original_name=name, file_type=extension, size=upload.size,
        sha256=digest.hexdigest(), is_image=extension in IMAGE_FORMATS, storage_path=relative,
    )


def get_key_record(user, key, label=""):
    """Find or create the metadata row for a key. The key itself is not saved."""
    key_id = crypto.fingerprint(key)
    record, _ = EncryptionKeyMetadata.objects.get_or_create(
        user=user, fingerprint=key_id,
        defaults={"label": label.strip()[:100] or f"Key {key_id[:8]}"},
    )
    return record


def encrypt_file(record, key, delete_original=True):
    if record.status == UploadedFile.Status.ENCRYPTED:
        raise ValidationError("This file is already encrypted.")
    original = record.storage_path
    if not original or not full_path(original).is_file():
        raise ValidationError("The original file is missing. Please upload it again.")

    relative = new_storage_path("encrypted", record.user, "enc")
    target_path = full_path(relative)
    try:
        with open(full_path(original), "rb") as source, open(target_path, "wb") as target:
            nonce, tag = crypto.encrypt_stream(source, target, key)
        with transaction.atomic():  # save everything, or nothing
            EncryptedFile.objects.create(
                file=record, user=record.user, key=get_key_record(record.user, key),
                nonce=nonce.hex(), auth_tag=tag.hex(), storage_path=relative,
                encrypted_size=target_path.stat().st_size,
            )
            record.status = UploadedFile.Status.ENCRYPTED
            if delete_original:
                record.storage_path = ""
            record.save(update_fields=["status", "storage_path"])
    except IntegrityError:
        target_path.unlink(missing_ok=True)
        raise ValidationError("This file is already encrypted.") from None
    except Exception:
        target_path.unlink(missing_ok=True)  # do not leave half finished files
        raise
    if delete_original:
        remove_file(original)


def decrypt(source, key, record=None):
    """Decrypt the open file `source`. Returns a temporary file with the plaintext.

    `record` is the matching database record, or None when the user uploads an .enc
    file whose record was deleted. The temporary file deletes itself when closed and
    is returned only after the authentication tag has been verified.
    """
    if record and crypto.fingerprint(key) != record.encrypted.key.fingerprint:
        raise crypto.DecryptionError("Incorrect key for this file.")
    damaged = "Integrity check failed: the encrypted file has been modified or damaged."

    temp_dir = Path(settings.STORAGE_DIR) / "temp"
    temp_dir.mkdir(parents=True, exist_ok=True)
    output = tempfile.TemporaryFile(dir=temp_dir)
    try:
        digest = crypto.decrypt_stream(source, output, key)
        if record and digest != record.sha256:
            raise crypto.DecryptionError(damaged)
    except crypto.DecryptionError as error:
        output.close()
        # If the key matched the record, the data itself must be damaged.
        raise crypto.DecryptionError(damaged if record else str(error)) from None
    except Exception:
        output.close()
        raise

    if record:
        record.encrypted.last_decrypted_at = timezone.now()
        record.encrypted.save(update_fields=["last_decrypted_at"])
    output.seek(0)
    return output


def name_from_enc_file(upload_name):
    """"report.pdf.enc" -> "report.pdf". Used only when there is no record of the file."""
    name = clean_filename(upload_name)
    if name.lower().endswith(".enc"):
        name = name[:-4]
    # Browsers save a second download as "report.pdf (1).enc".
    return re.sub(r" \(\d+\)$", "", name) or "decrypted-file"


def delete_file(record):
    encrypted = getattr(record, "encrypted", None)
    paths = [record.storage_path, encrypted.storage_path if encrypted else ""]
    record.delete()  # also deletes the EncryptedFile row
    for path in paths:
        remove_file(path)
