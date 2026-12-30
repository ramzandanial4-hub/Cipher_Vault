"""Database tables. Note: NO table has a column for a raw AES key."""
import uuid

from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    """Django's user (username, hashed password, date_joined) with a unique email."""

    email = models.EmailField(unique=True)


class UploadedFile(models.Model):
    class Status(models.TextChoices):
        UPLOADED = "uploaded", "Uploaded"
        ENCRYPTED = "encrypted", "Encrypted"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="files")
    original_name = models.CharField(max_length=255)
    file_type = models.CharField(max_length=10)  # extension, for example "pdf"
    size = models.PositiveBigIntegerField()
    sha256 = models.CharField(max_length=64)  # proves the decrypted file is identical
    is_image = models.BooleanField(default=False)
    storage_path = models.CharField(max_length=255, blank=True)  # empty once plaintext is removed
    status = models.CharField(max_length=10, choices=Status.choices, default=Status.UPLOADED)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at"]


class EncryptionKeyMetadata(models.Model):
    """Information ABOUT a key. The key itself is never saved."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="keys")
    label = models.CharField(max_length=100)
    fingerprint = models.CharField(max_length=32)
    algorithm = models.CharField(max_length=20, default="AES-256-GCM")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        constraints = [models.UniqueConstraint(fields=["user", "fingerprint"], name="unique_key_per_user")]


class EncryptedFile(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    file = models.OneToOneField(UploadedFile, on_delete=models.CASCADE, related_name="encrypted")
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="encrypted_files")
    key = models.ForeignKey(EncryptionKeyMetadata, on_delete=models.RESTRICT, related_name="encrypted_files")
    algorithm = models.CharField(max_length=20, default="AES-256-GCM")
    nonce = models.CharField(max_length=24, unique=True)  # hex; a nonce must never repeat
    auth_tag = models.CharField(max_length=32)  # hex
    storage_path = models.CharField(max_length=255)
    encrypted_size = models.PositiveBigIntegerField()
    encrypted_at = models.DateTimeField(auto_now_add=True)
    last_decrypted_at = models.DateTimeField(null=True, blank=True)


class ActivityLog(models.Model):
    class Status(models.TextChoices):
        SUCCESS = "success", "Success"
        FAILED = "failed", "Failed"

    user = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL, related_name="logs")
    activity = models.CharField(max_length=40)
    # Plain fields (not foreign keys) so the history remains after a file is deleted.
    file_id = models.UUIDField(null=True, blank=True)
    file_name = models.CharField(max_length=255, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices)
    details = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-timestamp", "-id"]

    @property
    def title(self):
        """"FILE_UPLOAD" -> "FILE UPLOAD" for showing on the page."""
        return self.activity.replace("_", " ")
