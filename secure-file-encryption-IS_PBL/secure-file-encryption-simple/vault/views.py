"""All pages and actions of the website."""
from datetime import timedelta
from urllib.parse import quote

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import authenticate, login, logout, update_session_auth_hash
from django.contrib.auth.password_validation import validate_password
from django.contrib.auth.validators import UnicodeUsernameValidator
from django.core.exceptions import ValidationError
from django.core.paginator import Paginator
from django.core.validators import validate_email
from django.db.models import Count
from django.http import FileResponse, Http404, JsonResponse
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from . import crypto, files
from .helpers import error_response, get_owned_file, log_activity, login_needed, rate_limit
from .models import ActivityLog, EncryptedFile, EncryptionKeyMetadata, UploadedFile, User

ACTIVITIES = [
    "USER_REGISTER", "LOGIN", "LOGOUT", "PASSWORD_CHANGE", "FILE_UPLOAD", "FILE_ENCRYPT",
    "FILE_DECRYPT", "FILE_DOWNLOAD", "FILE_DELETE", "KEY_GENERATE", "KEY_DELETE",
    "UNAUTHORIZED_ACCESS",
]
CONTENT_TYPES = {"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg",
                 "bmp": "image/bmp", "webp": "image/webp"}


def user_files(request):
    """Only the logged in user's files."""
    return UploadedFile.objects.filter(user=request.user).select_related("encrypted__key")


# ============ Account ============

@rate_limit("register", 20, 3600)
def register(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    username = request.POST.get("username", "").strip()
    email = request.POST.get("email", "").strip().lower()
    if request.method == "POST":
        password = request.POST.get("password", "")
        try:
            if not username or len(username) > 150:
                raise ValidationError("Please enter a username (up to 150 characters).")
            UnicodeUsernameValidator()(username)
            validate_email(email)
            if len(email) > 254:
                raise ValidationError("The email address is too long.")
            if User.objects.filter(username=username).exists():
                raise ValidationError("A user with that username already exists.")
            if User.objects.filter(email__iexact=email).exists():
                raise ValidationError("This email is already registered.")
            if password != request.POST.get("confirm", ""):
                raise ValidationError("The two passwords do not match.")
            if len(password) > 128:
                raise ValidationError("The password is too long.")
            validate_password(password, User(username=username, email=email))
        except ValidationError as error:
            messages.error(request, " ".join(error.messages))
        else:
            user = User.objects.create_user(username, email, password)  # hashes the password
            log_activity(request, "USER_REGISTER", user=user, details="New account created")
            messages.success(request, "Account created. You can sign in now.")
            return redirect("login")
    return render(request, "auth.html", {"register": True, "username": username, "email": email})


@rate_limit("login", 10, 60)
def sign_in(request):
    if request.user.is_authenticated:
        return redirect("dashboard")
    username = request.POST.get("username", "").strip()[:150]
    if request.method == "POST":
        password = request.POST.get("password", "")
        user = authenticate(request, username=username, password=password) if len(password) <= 128 else None
        if user:
            login(request, user)
            log_activity(request, "LOGIN", user=user, details="Signed in")
            return redirect("dashboard")
        account = User.objects.filter(username=username).first()
        log_activity(request, "LOGIN", success=False, user=account,
                     details="Wrong password" if account else "Unknown username")
        # The same message in both cases, so usernames cannot be guessed here.
        messages.error(request, "Invalid username or password.")
    return render(request, "auth.html", {"username": username})


@require_POST
@login_needed
def sign_out(request):
    log_activity(request, "LOGOUT", details="Signed out")
    logout(request)  # deletes the session on the server
    return redirect("login")


@login_needed
@rate_limit("password", 5, 60)
def profile(request):
    if request.method == "POST":
        new = request.POST.get("new_password", "")
        if not request.user.check_password(request.POST.get("old_password", "")):
            log_activity(request, "PASSWORD_CHANGE", success=False, details="Wrong current password")
            messages.error(request, "Current password is incorrect.")
        else:
            try:
                if len(new) > 128:
                    raise ValidationError("The password is too long.")
                validate_password(new, request.user)
            except ValidationError as error:
                messages.error(request, " ".join(error.messages))
            else:
                request.user.set_password(new)
                request.user.save(update_fields=["password"])
                update_session_auth_hash(request, request.user)  # other sessions are signed out
                log_activity(request, "PASSWORD_CHANGE", details="Password changed")
                messages.success(request, "Password changed. Other sessions were signed out.")
        return redirect("profile")
    return render(request, "profile.html")


# ============ Dashboard and logs ============

@login_needed
def dashboard(request):
    mine = user_files(request)
    encrypted = EncryptedFile.objects.filter(user=request.user)
    logs = ActivityLog.objects.filter(user=request.user)
    failed = logs.filter(status="failed", timestamp__gte=timezone.now() - timedelta(hours=24))

    checks = [
        (mine.exclude(storage_path="").count(), "file(s) still have an unencrypted copy on the server."),
        (failed.filter(activity="LOGIN").count(), "failed login attempt(s) in the last 24 hours."),
        (failed.filter(activity="FILE_DECRYPT").count(), "failed decryption attempt(s) in the last 24 hours."),
        (failed.filter(activity="UNAUTHORIZED_ACCESS").count(), "blocked access attempt(s) in the last 24 hours."),
    ]
    return render(request, "dashboard.html", {
        "stats": [
            ("Total uploaded files", mine.count(), "bi-files"),
            ("Total encrypted files", encrypted.count(), "bi-lock-fill"),
            ("Total decrypted files", encrypted.filter(last_decrypted_at__isnull=False).count(), "bi-unlock-fill"),
            ("Total encrypted images", encrypted.filter(file__is_image=True).count(), "bi-image-fill"),
        ],
        "warnings": [f"{count} {text}" for count, text in checks if count],
        "logs": logs[:8],
    })


@login_needed
def activity_logs(request):
    logs = ActivityLog.objects.filter(user=request.user)
    status = request.GET.get("status", "")
    activity = request.GET.get("activity", "")
    if status in ("success", "failed"):
        logs = logs.filter(status=status)
    if activity in ACTIVITIES:
        logs = logs.filter(activity=activity)
    page = Paginator(logs, 15).get_page(request.GET.get("page"))
    return render(request, "logs.html", {
        "page": page, "logs": page, "status": status, "activity": activity,
        "activities": [(a, a.replace("_", " ")) for a in ACTIVITIES],
    })


# ============ Upload, delete, download ============

def store_upload(request):
    """Validate and store the uploaded file. Raises ValidationError."""
    upload = request.FILES.get("file")
    try:
        if upload is None:
            raise ValidationError("No file was provided.")
        record = files.save_upload(request.user, upload)
    except ValidationError:
        log_activity(request, "FILE_UPLOAD", success=False, details="Upload rejected by validation")
        raise
    log_activity(request, "FILE_UPLOAD", file=record, details=f"{record.size} bytes")
    return record


@login_needed
@rate_limit("upload", 60, 60)
def upload_page(request):
    if request.method == "POST":  # app.js sends one file per request, to show progress
        try:
            record = store_upload(request)
        except ValidationError as error:
            name = files.clean_filename(request.FILES["file"].name) if "file" in request.FILES else "Upload"
            messages.error(request, f"{name}: {error.messages[0]}")
            return JsonResponse({"error": error.messages[0]}, status=400)
        messages.success(request, f"{record.original_name} uploaded.")
        return JsonResponse({"next": reverse("upload")})
    return render(request, "upload.html", {
        "files": user_files(request), "page": "upload",
        "accept": ",".join(f".{e}" for e in files.ALLOWED_EXTENSIONS),
        "max_mb": settings.MAX_UPLOAD_SIZE // 1048576,
    })


@require_POST
@login_needed
def delete(request, file_id):
    record = get_owned_file(request, file_id)
    log_activity(request, "FILE_DELETE", file=record, details="File and encrypted copy deleted")
    files.delete_file(record)
    messages.success(request, "File deleted.")
    back = request.POST.get("back", "")
    pages = ["upload", "encrypt", "decrypt"]
    return redirect(back if back in pages else "upload")


@login_needed
def download(request, file_id):
    """Download the encrypted (.enc) copy."""
    record = get_owned_file(request, file_id)
    encrypted = getattr(record, "encrypted", None)
    path = files.full_path(encrypted.storage_path) if encrypted else None
    if path is None or not path.is_file():
        return error_response(request, "The encrypted file is not available.", 400)
    log_activity(request, "FILE_DOWNLOAD", file=record, details="Encrypted copy downloaded")
    return FileResponse(open(path, "rb"), as_attachment=True,
                        filename=f"{record.original_name}.enc", content_type="application/octet-stream")


# ============ Encryption ============

def encrypt_record(request, record):
    """Encrypt a stored file with the key from the form. Raises ValidationError."""
    try:
        try:
            key = crypto.text_to_key(request.POST.get("key", ""))
        except crypto.DecryptionError as error:
            raise ValidationError(str(error)) from None
        files.encrypt_file(record, key, delete_original="delete_original" in request.POST)
    except ValidationError:
        log_activity(request, "FILE_ENCRYPT", success=False, file=record, details="Encryption rejected")
        raise
    log_activity(request, "FILE_ENCRYPT", file=record, details="Encrypted with AES-256-GCM")
    messages.success(request, f"{record.original_name} is now encrypted.")


@login_needed
def encrypt_page(request):
    mine = user_files(request)
    wanted = {"file": None, "done": None}
    for name, status in (("file", "uploaded"), ("done", "encrypted")):
        wanted[name] = next((f for f in mine if str(f.id) == request.GET.get(name) and f.status == status), None)
    return render(request, "encrypt.html", {
        "files": mine, "selected": wanted["file"], "done": wanted["done"], "page": "encrypt",
    })


@require_POST
@login_needed
@rate_limit("encrypt", 30, 60)
def encrypt_action(request, file_id):
    record = get_owned_file(request, file_id)
    page = reverse("encrypt")
    try:
        encrypt_record(request, record)
    except ValidationError as error:
        return JsonResponse({"error": error.messages[0]}, status=400)
    return JsonResponse({"next": f"{page}?done={record.id}"})


# ============ Decryption ============

@login_needed
def decrypt_page(request):
    encrypted = user_files(request).filter(status="encrypted")
    return render(request, "decrypt.html", {
        "files": encrypted, "page": "decrypt",
        "selected": next((f for f in encrypted if str(f.id) == request.GET.get("file")), None),
        "max_mb": settings.MAX_UPLOAD_SIZE // 1048576,
    })


def send_decrypted(request, output, name, record):
    """Send the verified plaintext to the user. It is never stored on the server."""
    log_activity(request, "FILE_DECRYPT", file=record, file_name=name, details="Authentication tag verified")
    log_activity(request, "FILE_DOWNLOAD", file=record, file_name=name, details="Decrypted copy sent to user")
    response = FileResponse(output, as_attachment=True, filename=name,
                            content_type=CONTENT_TYPES.get(files.extension_of(name), "application/octet-stream"))
    response["Cache-Control"] = "no-store"
    response["X-File-Name"] = quote(name)
    response["X-Original-Verified"] = "yes" if record else "no"
    return response


def decryption_failed(request, error, record=None, file_name=""):
    message = error.messages[0] if isinstance(error, ValidationError) else str(error)
    log_activity(request, "FILE_DECRYPT", success=False, file=record, file_name=file_name, details=message)
    return JsonResponse({"error": message}, status=400)


@require_POST
@login_needed
@rate_limit("decrypt", 20, 60)
def decrypt_stored(request, file_id):
    """Decrypt the encrypted copy kept on the server."""
    record = get_owned_file(request, file_id)
    try:
        key = crypto.text_to_key(request.POST.get("key", ""))
        encrypted = getattr(record, "encrypted", None)
        if encrypted is None:
            raise ValidationError("This file has not been encrypted yet.")
        path = files.full_path(encrypted.storage_path)
        if not path.is_file():
            raise ValidationError("The encrypted file is missing from storage.")
        with open(path, "rb") as source:
            output = files.decrypt(source, key, record)
    except (crypto.DecryptionError, ValidationError) as error:
        return decryption_failed(request, error, record)
    return send_decrypted(request, output, record.original_name, record)


@require_POST
@login_needed
@rate_limit("decrypt", 20, 60)
def decrypt_upload(request):
    """Decrypt an .enc file chosen from the user's computer. The upload is not stored."""
    upload = request.FILES.get("file")
    if upload is None:
        return decryption_failed(request, ValidationError("Please choose an encrypted (.enc) file."))
    upload_name = files.clean_filename(upload.name)
    record = None
    try:
        if upload.size > settings.MAX_UPLOAD_SIZE + crypto.OVERHEAD:
            raise ValidationError("The encrypted file is too large.")
        key = crypto.text_to_key(request.POST.get("key", ""))

        # The file is recognised by its header, and matched to a record by its unique nonce.
        nonce = crypto.read_nonce(upload.file)
        match = EncryptedFile.objects.select_related("file").filter(nonce=nonce.hex()).first()
        if match and match.user_id != request.user.id:
            log_activity(request, "UNAUTHORIZED_ACCESS", success=False,
                         details="Tried to decrypt another user's encrypted file")
            return JsonResponse({"error": "You are not allowed to decrypt this file."}, status=403)
        record = match.file if match else None

        name = record.original_name if record else files.name_from_enc_file(upload_name)
        output = files.decrypt(upload.file, key, record)
    except (crypto.DecryptionError, ValidationError) as error:
        return decryption_failed(request, error, record, upload_name)
    return send_decrypted(request, output, name, record)


# ============ Key management ============

@login_needed
@rate_limit("keys", 30, 60)
def keys(request):
    new_key = ""
    if request.method == "POST":
        key = crypto.generate_key()
        record = files.get_key_record(request.user, key, request.POST.get("label", ""))
        log_activity(request, "KEY_GENERATE", details=f"Key ID {record.fingerprint[:8]}")
        new_key = crypto.key_to_text(key)  # shown once, never stored
        if request.headers.get("X-Requested-With") == "fetch":
            response = JsonResponse({"key": new_key})
            response["Cache-Control"] = "no-store"
            return response
    records = EncryptionKeyMetadata.objects.filter(user=request.user).annotate(files_count=Count("encrypted_files"))
    return render(request, "keys.html", {"records": records.order_by("-created_at"), "new_key": new_key})


def get_owned_key(request, key_id):
    record = EncryptionKeyMetadata.objects.filter(id=key_id).first()
    if record and record.user_id != request.user.id:
        log_activity(request, "UNAUTHORIZED_ACCESS", success=False,
                     details="Tried to access another user's key record")
        record = None
    if record is None:
        raise Http404
    return record


@require_POST
@login_needed
def rename_key(request, key_id):
    record = get_owned_key(request, key_id)
    label = request.POST.get("label", "").strip()
    if label and len(label) <= 100:
        record.label = label
        record.save(update_fields=["label"])
        messages.success(request, "Key renamed.")
    else:
        messages.error(request, "The label must be 1 to 100 characters.")
    return redirect("keys")


@require_POST
@login_needed
def delete_key(request, key_id):
    record = get_owned_key(request, key_id)
    if record.encrypted_files.exists():
        messages.error(request, "This key is used by encrypted files, so its record cannot be deleted.")
    else:
        log_activity(request, "KEY_DELETE", details=f"Key ID {record.fingerprint[:8]}")
        record.delete()
        messages.success(request, "Key record deleted.")
    return redirect("keys")


# ============ Error pages ============

def not_found(request, exception):
    return error_response(request, "File or page not found.", 404)


def server_error(request):
    return error_response(request, "Something went wrong on the server.", 500)


def csrf_failure(request, reason=""):
    return error_response(request, "Security check failed. Refresh the page and try again.", 403)
