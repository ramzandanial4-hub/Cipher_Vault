"""Small tools used by the views: logging, login check, rate limit, ownership."""
import logging
import time
from functools import wraps

from django.conf import settings
from django.core.cache import cache
from django.http import Http404, JsonResponse
from django.shortcuts import redirect, render

from .models import ActivityLog, UploadedFile

logger = logging.getLogger("security")


def log_activity(request, activity, success=True, user=None, file=None, details="", file_name=""):
    """Save an event. NEVER pass passwords, keys or file contents to this function."""
    if user is None and request.user.is_authenticated:
        user = request.user
    status = "success" if success else "failed"
    ip = request.META.get("REMOTE_ADDR") or None
    ActivityLog.objects.create(
        user=user, activity=activity, status=status, details=details[:255], ip_address=ip,
        file_id=file.id if file else None,
        file_name=file.original_name if file else file_name[:255],
    )
    logger.info("activity=%s status=%s user_id=%s file_id=%s ip=%s",
                activity, status, user.id if user else "-", file.id if file else "-", ip)


def from_script(request):
    """True when the request was sent by our JavaScript (it expects JSON errors)."""
    return request.headers.get("X-Requested-With") == "fetch"


def error_response(request, message, status):
    if from_script(request):
        return JsonResponse({"error": message}, status=status)
    return render(request, "error.html", {"message": message}, status=status)


def login_needed(view):
    """Only logged in users may use the view. Other attempts are logged."""
    @wraps(view)
    def wrapper(request, *args, **kwargs):
        if request.user.is_authenticated:
            response = view(request, *args, **kwargs)
            response.headers.setdefault("Cache-Control", "no-store")
            return response
        if request.path != "/":  # simply opening the website is not an attack
            log_activity(request, "UNAUTHORIZED_ACCESS", success=False,
                         details=f"{request.method} {request.path} without login")
        if from_script(request):
            return JsonResponse({"error": "Please sign in again."}, status=401)
        return redirect("login")
    return wrapper


def rate_limit(name, limit, seconds):
    """Allow only `limit` POST requests per `seconds` for each user (or IP address)."""
    def decorator(view):
        @wraps(view)
        def wrapper(request, *args, **kwargs):
            if request.method == "POST":
                who = request.user.pk if request.user.is_authenticated else request.META.get("REMOTE_ADDR")
                cache_key = f"limit:{name}:{who}"
                now = time.time()
                recent = [t for t in cache.get(cache_key, []) if now - t < seconds]
                if len(recent) >= limit:
                    wait = int(seconds - (now - recent[0])) + 1
                    return error_response(request, f"Too many requests. Try again in {wait} seconds.", 429)
                cache.set(cache_key, recent + [now], seconds)
            return view(request, *args, **kwargs)
        return wrapper
    return decorator


def get_owned_file(request, file_id):
    """Return the user's own file. Every file action goes through this check."""
    record = UploadedFile.objects.select_related("encrypted__key").filter(id=file_id).first()
    if record and record.user_id != request.user.id:
        log_activity(request, "UNAUTHORIZED_ACCESS", success=False,
                     details=f"Tried to access another user's file ({file_id})")
        record = None
    # Same answer for "not found" and "not yours", so file IDs cannot be probed.
    if record is None:
        raise Http404
    return record


def limit_request_size(get_response):
    """Middleware: reject huge requests before they are read."""
    def middleware(request):
        length = request.META.get("CONTENT_LENGTH") or "0"
        if length.isdigit() and int(length) > settings.MAX_UPLOAD_SIZE + 1024 * 1024:
            message = f"File is too large. Maximum is {settings.MAX_UPLOAD_SIZE // 1048576} MB."
            if request.user.is_authenticated:
                activity = "FILE_DECRYPT" if "decrypt" in request.path else "FILE_UPLOAD"
                log_activity(request, activity, success=False, details="Request too large")
            return JsonResponse({"error": message}, status=413)
        return get_response(request)
    return middleware
