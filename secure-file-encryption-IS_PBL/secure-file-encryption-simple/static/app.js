// All JavaScript of the website. Plain JavaScript, no libraries.

// ---------- small helpers ----------
const one = (selector, parent = document) => parent.querySelector(selector);
const all = (selector, parent = document) => parent.querySelectorAll(selector);
// An AES-256 key is 32 bytes: 43 Base64 characters followed by "=".
const isValidKey = (text) => /^[A-Za-z0-9+/]{43}=$/.test(text.trim());

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1048576).toFixed(2)} MB`;
}

function addCloseButton(box) {
  one(".btn-close", box).onclick = () => box.remove();
  setTimeout(() => box.remove(), 6000);
}

function toast(text, type = "success") {
  const box = document.createElement("div");
  box.className = `alert alert-${type} d-flex gap-2 shadow`;
  box.innerHTML = '<span class="flex-grow-1"></span><button type="button" class="btn-close" aria-label="Close"></button>';
  box.firstChild.textContent = text; // textContent: never treated as HTML
  one("#toasts").append(box);
  addCloseButton(box);
}

function saveFile(blob, filename) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function showProgress(form, percent, text) {
  const area = one(".progress-area", form);
  area.hidden = percent === null;
  if (percent === null) return;
  one(".progress-label", area).textContent = text;
  one(".progress-bar", area).style.width = `${percent}%`;
}

// Send form data in the background so that we can show upload progress.
// XMLHttpRequest is used because fetch() cannot report upload progress.
function send(url, data, { onProgress, wantFile } = {}) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open("POST", url);
    request.setRequestHeader("X-Requested-With", "fetch");
    request.responseType = wantFile ? "blob" : "text";
    if (onProgress) request.upload.onprogress = (e) => onProgress(Math.round((e.loaded / e.total) * 100));
    request.onerror = () => reject(new Error("Cannot reach the server. Is it still running?"));
    request.onload = async () => {
      if (request.status === 401) location.href = "/login/";
      if (request.status < 300 && wantFile) return resolve(request);
      const text = wantFile ? await request.response.text() : request.responseText;
      let body = {};
      try { body = JSON.parse(text); } catch { /* not JSON */ }
      if (request.status < 300) return resolve(body);
      const error = new Error(body.error || "The request failed.");
      error.status = request.status;
      reject(error);
    };
    request.send(data);
  });
}

// ---------- every page ----------
all(".toast-message").forEach(addCloseButton);
JSON.parse(sessionStorage.getItem("uploadProblems") || "[]").forEach((text) => toast(text, "danger"));
sessionStorage.removeItem("uploadProblems");

// Show dates in the visitor's own time zone.
all("time[datetime]").forEach((t) => { t.textContent = new Date(t.dateTime).toLocaleString(); });

// Sidebar on phones
if (one("#menu-button")) {
  const toggle = (open) => { one("#sidebar").classList.toggle("open", open); one("#backdrop").hidden = !open; };
  one("#menu-button").onclick = () => toggle(true);
  one("#backdrop").onclick = () => toggle(false);
}

// Forms that ask "are you sure?" or ask for a new value first
all("form[data-confirm]").forEach((form) => {
  form.onsubmit = () => window.confirm(form.dataset.confirm);
});
all("form[data-prompt]").forEach((form) => {
  form.onsubmit = () => {
    const value = window.prompt(form.dataset.prompt, form.elements.label.value);
    if (!value || !value.trim()) return false;
    form.elements.label.value = value.trim();
    return true;
  };
});

all("#filters select").forEach((select) => { select.onchange = () => select.form.submit(); });

// ---------- drag and drop ----------
all(".dropzone").forEach((zone) => {
  const input = one("input[type=file]", zone);
  zone.ondragover = (e) => { e.preventDefault(); zone.classList.add("over"); };
  zone.ondragleave = () => zone.classList.remove("over");
  zone.ondrop = (e) => {
    e.preventDefault();
    zone.classList.remove("over");
    const list = new DataTransfer();
    const dropped = [...e.dataTransfer.files];
    (input.multiple ? dropped : dropped.slice(0, 1)).forEach((f) => list.items.add(f));
    if (!list.files.length) return;
    input.files = list.files;
    input.dispatchEvent(new Event("change"));
  };
});

// ---------- keys ----------
// Every key input: show/hide, load from a .key file, warn about a wrong format.
all(".key-field").forEach((field) => {
  const form = field.closest("form");
  field.addEventListener("input", () => {
    one(".key-warning", form).hidden = !field.value || isValidKey(field.value);
  });
  one(".toggle-key", form).onclick = () => { field.type = field.type === "password" ? "text" : "password"; };
  one(".load-key", form).onchange = async (event) => {
    const file = event.target.files[0];
    event.target.value = "";
    if (!file) return;
    const text = file.size < 1000 ? (await file.text()).trim() : "";
    if (!isValidKey(text)) return toast("That file does not contain a valid AES-256 key.", "danger");
    field.value = text;
    field.dispatchEvent(new Event("input"));
  };
});

// Every "new key" box: show, copy, download.
all(".key-box").forEach((box) => {
  one(".show-key", box).onclick = (e) => {
    const hidden = e.target.textContent === "Show";
    one("code", box).textContent = hidden ? box.dataset.key : "•".repeat(44);
    e.target.textContent = hidden ? "Hide" : "Show";
  };
  one(".copy-key", box).onclick = async () => {
    try {
      await navigator.clipboard.writeText(box.dataset.key);
      toast("Key copied to clipboard.");
    } catch {
      one("code", box).textContent = box.dataset.key;
      toast("Copy was blocked by the browser. Select the key and copy it manually.", "danger");
    }
  };
  one(".save-key", box).onclick = () => saveFile(new Blob([box.dataset.key]), `aes-key-${Date.now()}.key`);
});

// ---------- upload page ----------
const uploadForm = one("#upload-form");
if (uploadForm) {
  const input = one("input[type=file]", uploadForm);
  const maxMb = Number(uploadForm.dataset.maxMb);
  let queue = [];

  input.onchange = () => {
    queue = [...input.files].filter((file) => {
      const ok = file.size <= maxMb * 1048576;
      if (!ok) toast(`${file.name}: Maximum size is ${maxMb} MB.`, "danger");
      return ok;
    });
    const body = one("#queue tbody");
    body.replaceChildren();
    for (const file of queue) {
      const row = body.insertRow();
      const extension = file.name.includes(".") ? `.${file.name.split(".").pop().toLowerCase()}` : "-";
      [file.name, extension, formatSize(file.size)].forEach((text) => { row.insertCell().textContent = text; });
    }
    one("#queue").hidden = !queue.length;
    one(".upload-text").textContent = `Upload ${queue.length} file(s)`;
  };

  uploadForm.onsubmit = async (event) => {
    event.preventDefault();
    one("#queue button").disabled = true;
    const problems = [];
    for (const file of queue) { // one request per file
      const data = new FormData();
      data.append("csrfmiddlewaretoken", uploadForm.elements.csrfmiddlewaretoken.value);
      data.append("file", file);
      try {
        await send(uploadForm.action, data, { onProgress: (p) => showProgress(uploadForm, p, `Uploading ${file.name} - ${p}%`) });
      } catch (error) {
        // Validation errors (400) are already saved by the server as messages.
        if (error.status !== 400) problems.push(`${file.name}: ${error.message}`);
      }
    }
    // Reload to show the new file list; other errors are shown after the reload.
    sessionStorage.setItem("uploadProblems", JSON.stringify(problems));
    location.reload();
  };
}

// ---------- encryption pages ----------
const encryptForm = one("#encrypt-form");
if (encryptForm) {
  const field = one(".key-field", encryptForm);
  const button = one("#encrypt-button");
  const box = one(".key-box", encryptForm);
  const saved = one("#saved-key");
  let generated = false; // true while the key in the input was just generated
  let busy = false;

  const update = () => {
    box.hidden = !generated;
    one("#saved-row").hidden = !generated;
    button.disabled = busy || !isValidKey(field.value) || (generated && !saved.checked);
  };

  field.addEventListener("input", () => { generated = false; update(); });
  saved.onchange = update;

  one("#generate-key").onclick = async (event) => {
    const data = new FormData();
    data.append("csrfmiddlewaretoken", encryptForm.elements.csrfmiddlewaretoken.value);
    try {
      const { key } = await send(event.currentTarget.dataset.url, data);
      field.value = key;
      field.dispatchEvent(new Event("input"));
      box.dataset.key = key;
      one("code", box).textContent = "•".repeat(44);
      one(".show-key", box).textContent = "Show";
      saved.checked = false;
      generated = true;
      update();
    } catch (error) {
      toast(error.message, "danger");
    }
  };

  encryptForm.onsubmit = async (event) => {
    event.preventDefault(); // sent in the background: the key stays in the form if it fails
    if (button.disabled) return;
    const data = new FormData(encryptForm);
    busy = true;
    update();
    showProgress(encryptForm, 100, "Encrypting...");
    try {
      const result = await send(encryptForm.action, data);
      location.href = result.next;
    } catch (error) {
      toast(error.message, "danger");
      busy = false;
      showProgress(encryptForm, null);
      update();
    }
  };
  update();
}

// ---------- decryption pages ----------
all(".decrypt-form").forEach((form) => {
  const field = one(".key-field", form);
  const button = one(".decrypt-button", form);
  const fileInput = one(".enc-file", form); // only the "upload" form has this
  const failed = one(".decrypt-failed", form);
  const done = one(".decrypt-done", form);
  let busy = false;
  let result = null;

  const update = () => { button.disabled = busy || !isValidKey(field.value) || Boolean(fileInput && !fileInput.files.length); };
  const fail = (message) => { one(".reason", failed).textContent = message; failed.hidden = false; };
  field.addEventListener("input", update);

  if (fileInput) {
    fileInput.onchange = () => {
      const file = fileInput.files[0];
      failed.hidden = done.hidden = true;
      // 32 extra bytes: encryption adds a small header and the authentication tag.
      const tooBig = file && file.size > Number(fileInput.dataset.maxMb) * 1048576 + 32;
      if (tooBig) { fail(`The file is too large. The maximum is ${fileInput.dataset.maxMb} MB.`); fileInput.value = ""; }
      one(".upload-fields", form).hidden = !fileInput.files.length;
      if (fileInput.files.length) {
        one(".chosen-name", form).textContent = file.name;
        one(".chosen-size", form).textContent = `(${formatSize(file.size)})`;
      }
      update();
    };
  }

  one(".result-download", form).onclick = () => saveFile(result.blob, result.name);

  form.onsubmit = async (event) => {
    event.preventDefault();
    if (button.disabled) return;
    const data = new FormData(form);
    busy = true;
    update();
    failed.hidden = done.hidden = true;
    showProgress(form, 100, "Verifying and decrypting...");
    try {
      const response = await send(form.action, data, {
        wantFile: true,
        onProgress: fileInput && ((p) => showProgress(form, p, p < 100 ? `Uploading ${p}%` : "Verifying and decrypting...")),
      });
      result = { blob: response.response, name: decodeURIComponent(response.getResponseHeader("X-File-Name")) };
      one(".result-name", done).textContent = result.name;
      one(".result-check", done).textContent = response.getResponseHeader("X-Original-Verified") === "yes"
        ? "SHA-256 matches the original: the file is byte for byte identical."
        : "Authentication tag verified: the content has not been modified.";
      // Images are shown as a preview. The server sends the right type for image files.
      const image = one(".result-image", done);
      image.hidden = !result.blob.type.startsWith("image/");
      if (!image.hidden) image.src = URL.createObjectURL(result.blob);
      done.hidden = false;
      field.value = "";
      field.type = "password";
      toast("Decryption successful. Integrity verified.");
    } catch (error) {
      fail(error.message);
      toast(error.message, "danger");
    } finally {
      busy = false;
      showProgress(form, null);
      update();
    }
  };
  update();
});
