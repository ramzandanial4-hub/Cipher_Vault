from django.apps import AppConfig


class VaultConfig(AppConfig):
    name = "vault"
    # The database tables are named "api_...". Keeping this name means a database
    # from the previous version of the project still works.
    label = "api"
