# CipherVault: Secure File & Image Encryption (AES-256-GCM)

A website where users register, upload files and images, encrypt them with
**AES-256-GCM**, and decrypt them with their own key. Images use the same File Encryption
and File Decryption pages as every other file (a preview is shown after decrypting an image).

Built with **Python and Django only**. The pages are normal HTML templates, with one small
JavaScript file. There is no Node.js, no build step and only one server to run.

---

## 1. Install and run

You need **Python 3.10 or newer** (on Windows, tick **"Add Python to PATH"** when installing).
The first run needs an internet connection to download three packages.

| System | What to do |
|---|---|
| Windows | Double-click `start.bat` |
| Linux / macOS | Run `bash start.sh` |

Then open **http://127.0.0.1:8000** and register an account. Keep the window open while
you use the website.

### The same steps by hand
```bash
python -m venv venv
venv\Scripts\activate              # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
python manage.py migrate           # creates the database (db.sqlite3)
python manage.py runserver
```

### Packages (requirements.txt)
| Package | Used for |
|---|---|
| Django | Website, database, login, password hashing, form (CSRF) protection |
| cryptography | AES-256-GCM encryption |
| Pillow | Checking that uploaded images are real images |

Bootstrap (the page styling) is already included in `static/vendor/`.

---

## 2. Folders and files

```
secure-file-encryption-simple/
├── start.bat / start.sh     Install and run
├── manage.py                Django command tool
├── requirements.txt
├── vault/                   All the Python code
│   ├── crypto.py            AES-256-GCM encryption and keys   <- read this first
│   ├── files.py             Check, save, encrypt, decrypt and delete files
│   ├── views.py             One function for each page or button
│   ├── helpers.py           Logging, login check, rate limit, file ownership
│   ├── models.py            Database tables
│   ├── urls.py              Which address calls which function
│   ├── settings.py          Settings
│   ├── tests.py             Automated tests
│   ├── apps.py, wsgi.py     Small files Django needs
│   └── migrations/          Creates the database tables
├── templates/               HTML pages (files starting with _ are reused pieces)
└── static/
    ├── app.js               All JavaScript
    ├── style.css            Colours and layout
    └── vendor/              Bootstrap and icons
```

Created when you run it: `db.sqlite3`, `storage/` (your files), `logs/security.log` and
`.secret_key`. Do not share these.

## 3. How a request works

```
Browser -> urls.py -> views.py -> files.py -> crypto.py
                         |            |
                     helpers.py    models.py -> db.sqlite3  (files go to storage/)
                         |
                     templates/ -> HTML back to the browser
```

Example, encrypting a file: you press **Encrypt** → `urls.py` calls `encrypt_action` in
`views.py` → it checks that the file is yours → `files.encrypt_file` → `crypto.encrypt_stream`
writes the `.enc` file → the database is updated → the page shows the result.

JavaScript (`app.js`) is only used for things plain HTML cannot do: drag and drop, upload
progress, the key buttons, and showing the decrypted result (with an image preview) on the same page.

---

## 4. How the encryption works

1. The key is 32 random bytes (256 bits) from Python's `secrets` module, shown as 44 characters.
2. Every encryption gets a new random 96-bit **nonce**.
3. The file is processed in 64 KB chunks, so large files do not fill the memory.
4. GCM adds a 128-bit **authentication tag** that detects any change.
5. Encrypted file layout: `"SFE1" | nonce (12 bytes) | ciphertext | tag (16 bytes)`.

When decrypting, the output goes to a private temporary file. It is sent to you only after
the tag has been verified. A wrong key or a changed file gives an error and **no data**.

You can decrypt a file stored in the website, or upload a `.enc` file you downloaded earlier.
Uploaded `.enc` files are matched to your records by their nonce, so the original name comes
back. If you deleted the record, the correct key still works.

**Keys are never saved.** The database keeps only a *fingerprint* that identifies a key.
If you lose your key, the file cannot be recovered.

## 5. Security

| Protection | How |
|---|---|
| Passwords | Stored hashed (PBKDF2); weak and common passwords are refused |
| Login | Django sessions, at most one day; logout ends the session on the server |
| Password change | Signs out your other sessions |
| Forged forms (CSRF) | Every form carries a secret token |
| Other users' files | Every file action checks the owner; attempts are logged |
| File names | Cleaned; files are saved under random names (no path traversal) |
| Uploads | Allowed types only, content must match the extension, size limits |
| Too many requests | Rate limits on login, register, upload, encrypt, decrypt, keys, password |
| Errors | `DEBUG` is off, so internal details are never shown |

Limit: 100 MB per file (change `MAX_UPLOAD_SIZE` in `vault/settings.py`).
Types: pdf, docx, txt, xlsx, pptx, zip, csv, json, md, png, jpg, jpeg, bmp, webp
(change `ALLOWED_EXTENSIONS` in `vault/files.py`).

## 6. Database

| Table | Holds |
|---|---|
| User | username, email, password hash, registration date |
| UploadedFile | owner, original name, type, size, SHA-256, status |
| EncryptedFile | file, owner, algorithm, nonce, tag, storage path, dates |
| EncryptionKeyMetadata | owner, label, fingerprint, algorithm, date (**never the key**) |
| ActivityLog | user, activity, file, status, details, IP address, time |

SQLite is used by default. For PostgreSQL: `pip install "psycopg[binary]"`, set the
environment variables `DB_ENGINE=postgresql`, `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`,
then run `python manage.py migrate`.

## 7. Keeping your data from the previous version

Before first starting this version, copy these from the old `backend` folder into this folder:
`db.sqlite3`, `.secret_key` and the `storage` folder. Then run `start.bat` or `start.sh`.
Your accounts, files and keys' records keep working. Old downloaded `.enc` files also work.

## 8. What changed from the previous version

| Before | Now |
|---|---|
| React + Vite + Node.js | HTML templates + one JavaScript file |
| Django REST Framework API under `/api/` | Normal Django pages (no separate API) |
| JWT tokens | Django's built-in login sessions |
| Two servers, two install steps | One server, one start file |
| Many service, view and component files | `crypto.py`, `files.py`, `views.py`, `helpers.py` |

If your course requires **React, a REST API or JWT**, use the previous version instead.

---

## 9. Tests

```bash
venv\Scripts\python manage.py test        # Linux/macOS: venv/bin/python manage.py test
```
38 tests: encryption, wrong key, modified data, all file and image types, uploading `.enc`
files, accounts, forged forms, other users' files, size and rate limits, and logs.

## 10. Demonstration steps

1. Register and sign in. Show the dashboard.
2. **Upload Files**: add a PDF.
3. **File Encryption**: select it, generate a key, download the key, encrypt, download the `.enc` file.
4. Open the `.enc` file in a text editor: it is unreadable.
5. **File Decryption**: upload the `.enc` file with a wrong key (error), then the correct key.
6. **Tampering test:** change the `.enc` file and upload it again. It is rejected:
   ```bash
   python -c "p=input('path to .enc file: '); d=bytearray(open(p,'rb').read()); d[20]^=1; open(p,'wb').write(d)"
   ```
7. Upload a PNG or JPG and encrypt it the same way. When you decrypt it, the image is shown.
8. Sign in as a second user: the first user's files are not visible.
9. **Activity Logs**: show successful and failed events.

## 11. Questions your teacher may ask

- **Why GCM?** It hides the data and also detects any change.
- **What is a nonce?** A number used once. It is not secret but must never repeat with the same key.
- **What is CSRF protection?** It stops another website from submitting forms using your login.
- **Why hash passwords but encrypt files?** Passwords only need checking; files must be recovered.

## 12. Limitations

- Made to run on your own computer. A real deployment needs HTTPS, a production server
  (`vault/wsgi.py`), a web server for `static/`, and `DJANGO_SECRET_KEY` / `DJANGO_ALLOWED_HOSTS`.
- Encryption happens on the server, so it sees the file and key while working.
- Between upload and encryption the original is stored unencrypted in a private folder.
- Deleting a file does not securely wipe the disk.
- File content checks are basic; there is no virus scanning.
- Rate limit counters reset when the server restarts.

## 13. Problems and solutions

| Problem | Solution |
|---|---|
| `python` is not recognized | Reinstall Python and tick "Add Python to PATH" |
| The page does not open | Keep the start window open; use http://127.0.0.1:8000 |
| Port 8000 already in use | Close the other program, or the previous version of this project |
| "Too many requests" | Wait a minute |
| "Security check failed" | Refresh the page and try again |
| Fresh start | Stop the server, delete `db.sqlite3` and `storage/` |
