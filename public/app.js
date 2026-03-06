const statusEl = document.getElementById("status");
const setupCard = document.getElementById("setup-card");
const loginCard = document.getElementById("login-card");
const vaultCard = document.getElementById("vault-card");
const setupForm = document.getElementById("setup-form");
const loginForm = document.getElementById("login-form");
const uploadForm = document.getElementById("upload-form");
const galleryEl = document.getElementById("gallery");
const logoutBtn = document.getElementById("logout-btn");

function showStatus(message, type = "success") {
  statusEl.textContent = message;
  statusEl.classList.remove("hidden", "error", "success");
  statusEl.classList.add(type);
}

function hideStatus() {
  statusEl.classList.add("hidden");
  statusEl.textContent = "";
  statusEl.classList.remove("error", "success");
}

async function getState() {
  const response = await fetch("/api/state");
  if (!response.ok) throw new Error("Unable to get app state.");
  return response.json();
}

async function requestJson(url, options = {}) {
  const response = await fetch(url, options);
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || "Request failed.");
  }
  return payload;
}

function prettySize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function renderGallery(items) {
  galleryEl.innerHTML = "";
  if (!items.length) {
    galleryEl.innerHTML = "<p>No media yet. Upload your first private item.</p>";
    return;
  }

  for (const item of items) {
    const card = document.createElement("article");
    card.className = "media-card";

    const isVideo = item.mimeType.startsWith("video/");
    const media = document.createElement(isVideo ? "video" : "img");
    media.src = item.contentUrl;
    media.alt = item.originalName || "vault media";
    if (isVideo) {
      media.controls = true;
      media.preload = "metadata";
    } else {
      media.loading = "lazy";
    }

    const meta = document.createElement("div");
    meta.className = "meta";
    meta.innerHTML = `<strong>${item.originalName}</strong><br>${prettySize(item.size)} • ${new Date(
      item.uploadedAt
    ).toLocaleString()}`;

    const removeBtn = document.createElement("button");
    removeBtn.textContent = "Delete";
    removeBtn.className = "delete";
    removeBtn.addEventListener("click", async () => {
      if (!window.confirm(`Delete "${item.originalName}" from vault?`)) return;
      try {
        await fetch(`/api/media/${item.id}`, { method: "DELETE" });
        await loadMedia();
        showStatus("Item deleted.", "success");
      } catch (error) {
        showStatus(error.message, "error");
      }
    });

    card.append(media, meta, removeBtn);
    galleryEl.append(card);
  }
}

async function loadMedia() {
  const payload = await requestJson("/api/media");
  renderGallery(payload.items || []);
}

async function refreshUi() {
  hideStatus();
  const state = await getState();

  setupCard.classList.toggle("hidden", state.initialized);
  loginCard.classList.toggle("hidden", !state.initialized || state.authenticated);
  vaultCard.classList.toggle("hidden", !state.authenticated);

  if (state.authenticated) {
    await loadMedia();
  } else {
    galleryEl.innerHTML = "";
  }
}

setupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = new FormData(setupForm).get("password");

  try {
    await requestJson("/api/setup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    showStatus("Vault created and unlocked.", "success");
    setupForm.reset();
    await refreshUi();
  } catch (error) {
    showStatus(error.message, "error");
  }
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = new FormData(loginForm).get("password");

  try {
    await requestJson("/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ password }),
    });
    showStatus("Vault unlocked.", "success");
    loginForm.reset();
    await refreshUi();
  } catch (error) {
    showStatus(error.message, "error");
  }
});

uploadForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const formData = new FormData(uploadForm);

  try {
    await fetch("/api/media", {
      method: "POST",
      body: formData,
    }).then(async (response) => {
      const payload = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(payload.error || "Upload failed.");
    });
    uploadForm.reset();
    await loadMedia();
    showStatus("Upload complete.", "success");
  } catch (error) {
    showStatus(error.message, "error");
  }
});

logoutBtn.addEventListener("click", async () => {
  await fetch("/api/logout", { method: "POST" });
  showStatus("Vault locked.", "success");
  await refreshUi();
});

refreshUi().catch((error) => {
  showStatus(error.message, "error");
});
