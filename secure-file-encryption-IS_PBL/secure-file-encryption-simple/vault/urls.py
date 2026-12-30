"""Every address of the website."""
from django.conf import settings
from django.urls import path, re_path
from django.views.static import serve

from . import views

urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("register/", views.register, name="register"),
    path("login/", views.sign_in, name="login"),
    path("logout/", views.sign_out, name="logout"),
    path("profile/", views.profile, name="profile"),
    path("logs/", views.activity_logs, name="logs"),

    path("upload/", views.upload_page, name="upload"),
    path("delete/<uuid:file_id>/", views.delete, name="delete"),
    path("download/<uuid:file_id>/", views.download, name="download"),

    path("encrypt/", views.encrypt_page, name="encrypt"),
    path("encrypt/<uuid:file_id>/", views.encrypt_action, name="encrypt_action"),

    path("decrypt/", views.decrypt_page, name="decrypt"),
    path("decrypt/upload/", views.decrypt_upload, name="decrypt_upload"),
    path("decrypt/<uuid:file_id>/", views.decrypt_stored, name="decrypt_stored"),

    path("keys/", views.keys, name="keys"),
    path("keys/<uuid:key_id>/rename/", views.rename_key, name="rename_key"),
    path("keys/<uuid:key_id>/delete/", views.delete_key, name="delete_key"),

    # CSS and JavaScript. (User files are NOT in this folder.)
    re_path(r"^static/(?P<path>.*)$", serve, {"document_root": settings.BASE_DIR / "static"}),
]

handler404 = "vault.views.not_found"
handler500 = "vault.views.server_error"
