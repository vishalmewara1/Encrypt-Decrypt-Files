(() => {
  const state = {
    activeKeyText: "",
    encryptFile: null,
    decryptFile: null,
    verifyFirstFile: null,
    verifySecondFile: null,
    lastEncrypted: null,
    lastDecrypted: null,
  };

  // --- Helpers ---
  const $ = (id) => document.getElementById(id);

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function showStatus(elId, message, type = "info") {
    const el = $(elId);
    el.textContent = message;
    el.className = `status-box status-${type}`;
  }

  function hideEl(elId) {
    $(elId).classList.add("hidden");
  }

  function showEl(elId) {
    $(elId).classList.remove("hidden");
  }

  function fileToBase64(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = String(reader.result || "");
        const commaIdx = result.indexOf(",");
        resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
      };
      reader.onerror = () => reject(new Error("Failed to read file."));
      reader.readAsDataURL(file);
    });
  }

  function readFileAsText(file) {
    return new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || "").trim());
      reader.onerror = () => reject(new Error("Failed to read key file."));
      reader.readAsText(file);
    });
  }

  function downloadBase64(base64Data, filename, mimeType = "application/octet-stream") {
    const binary = atob(base64Data);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    const blob = new Blob([bytes], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function downloadText(text, filename, mimeType = "text/plain;charset=utf-8") {
    const blob = new Blob([text], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function apiPost(url, payload = {}) {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await response.json();
    if (!response.ok || !data.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function setActiveKey(keyText) {
    state.activeKeyText = keyText.trim();
    $("active-key-text").value = state.activeKeyText;
    if (!$("encrypt-key-input").value.trim()) {
      $("encrypt-key-input").value = state.activeKeyText;
    }
    if (!$("decrypt-key-input").value.trim()) {
      $("decrypt-key-input").value = state.activeKeyText;
    }
    const hasKey = Boolean(state.activeKeyText);
    $("btn-copy-key").disabled = !hasKey;
    $("btn-download-key").disabled = !hasKey;
  }

  function setupDropzone(dropzoneId, inputId, metaId, onSelect) {
    const zone = $(dropzoneId);
    const input = $(inputId);
    const meta = $(metaId);

    const handleFile = (file) => {
      if (!file) return;
      meta.textContent = `${file.name} (${formatBytes(file.size)})`;
      onSelect(file);
    };

    input.addEventListener("change", () => handleFile(input.files[0]));

    zone.addEventListener("dragover", (e) => {
      e.preventDefault();
      zone.classList.add("dragover");
    });

    zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));

    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("dragover");
      const file = e.dataTransfer?.files?.[0];
      handleFile(file);
    });
  }

  // --- Tab Navigation ---
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      $(`tab-${target}`).classList.add("active");
    });
  });

  // --- Tab 1: Key Manager ---
  async function generateNewKeyAndSet(statusTargetId = "key-status") {
    showStatus(statusTargetId, "Generating cryptographically secure Fernet key...", "info");
    const data = await apiPost("/api/generate-key");
    setActiveKey(data.key_text);
    $("encrypt-key-input").value = data.key_text;
    $("decrypt-key-input").value = data.key_text;
    showStatus(
      statusTargetId,
      "New Fernet key generated! Keep it safe — you need it to decrypt your files.",
      "success"
    );
    return data.key_text;
  }

  $("btn-generate-key").addEventListener("click", async () => {
    try {
      await generateNewKeyAndSet("key-status");
    } catch (err) {
      showStatus("key-status", err.message, "error");
    }
  });

  $("active-key-text").addEventListener("input", (e) => {
    setActiveKey(e.target.value);
  });

  $("input-load-key-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const text = await readFileAsText(file);
      setActiveKey(text);
      $("encrypt-key-input").value = text;
      $("decrypt-key-input").value = text;
      showStatus("key-status", `Loaded key from '${file.name}'.`, "success");
    } catch (err) {
      showStatus("key-status", err.message, "error");
    }
  });

  $("btn-copy-key").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(state.activeKeyText);
      showStatus("key-status", "Secret key copied to clipboard.", "success");
    } catch {
      showStatus("key-status", "Could not copy automatically. Select and copy the key text.", "info");
    }
  });

  $("btn-download-key").addEventListener("click", () => {
    if (!state.activeKeyText) return;
    downloadText(state.activeKeyText, "secret.key");
  });

  // --- Tab 2: Encrypt ---
  setupDropzone("encrypt-dropzone", "encrypt-file-input", "encrypt-file-meta", (file) => {
    state.encryptFile = file;
    hideEl("encrypt-status");
  });

  $("encrypt-key-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const text = await readFileAsText(file);
      $("encrypt-key-input").value = text;
      setActiveKey(text);
      showStatus("encrypt-status", `Loaded encryption key from '${file.name}'.`, "info");
    } catch (err) {
      showStatus("encrypt-status", err.message, "error");
    }
  });

  $("btn-encrypt-gen-key").addEventListener("click", async () => {
    try {
      await generateNewKeyAndSet("encrypt-status");
    } catch (err) {
      showStatus("encrypt-status", err.message, "error");
    }
  });

  $("btn-encrypt").addEventListener("click", async () => {
    if (!state.encryptFile) {
      showStatus("encrypt-status", "Please select a file to encrypt first.", "error");
      return;
    }
    const keyText = ($("encrypt-key-input").value || state.activeKeyText).trim();
    if (!keyText) {
      showStatus("encrypt-status", "Please generate, paste, or upload an encryption key.", "error");
      return;
    }

    hideEl("encrypt-result");
    showStatus("encrypt-status", "Encrypting file with Fernet (AES-128-CBC + HMAC-SHA256)...", "info");

    try {
      const fileB64 = await fileToBase64(state.encryptFile);
      const data = await apiPost("/api/encrypt", {
        file_name: state.encryptFile.name,
        file_b64: fileB64,
        key_text: keyText,
      });

      state.lastEncrypted = data;
      $("enc-orig-name").textContent = `${data.original_name} (${formatBytes(data.original_size)})`;
      $("enc-size").textContent = `${data.encrypted_name} (${formatBytes(data.encrypted_size)})`;
      $("enc-sha256").textContent = data.sha256;
      $("enc-preview").textContent = `${data.ciphertext_preview}...`;
      showEl("encrypt-result");
      showStatus("encrypt-status", "File encrypted successfully! Download your .enc and .sha256 files below.", "success");
    } catch (err) {
      showStatus("encrypt-status", err.message, "error");
    }
  });

  $("btn-download-enc").addEventListener("click", () => {
    if (!state.lastEncrypted) return;
    downloadBase64(state.lastEncrypted.encrypted_b64, state.lastEncrypted.encrypted_name);
  });

  $("btn-download-sha").addEventListener("click", () => {
    if (!state.lastEncrypted) return;
    downloadText(state.lastEncrypted.hash_file_text, state.lastEncrypted.hash_file_name);
  });

  // --- Tab 3: Decrypt ---
  setupDropzone("decrypt-dropzone", "decrypt-file-input", "decrypt-file-meta", (file) => {
    state.decryptFile = file;
    hideEl("decrypt-status");
  });

  $("decrypt-key-file").addEventListener("change", async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    try {
      const text = await readFileAsText(file);
      $("decrypt-key-input").value = text;
      setActiveKey(text);
      showStatus("decrypt-status", `Loaded decryption key from '${file.name}'.`, "info");
    } catch (err) {
      showStatus("decrypt-status", err.message, "error");
    }
  });

  $("btn-decrypt").addEventListener("click", async () => {
    if (!state.decryptFile) {
      showStatus("decrypt-status", "Please select an encrypted (.enc) file first.", "error");
      return;
    }
    const keyText = ($("decrypt-key-input").value || state.activeKeyText).trim();
    if (!keyText) {
      showStatus("decrypt-status", "Please provide the decryption key (.key).", "error");
      return;
    }

    hideEl("decrypt-result");
    showStatus("decrypt-status", "Verifying HMAC tag and decrypting file...", "info");

    try {
      const fileB64 = await fileToBase64(state.decryptFile);
      const data = await apiPost("/api/decrypt", {
        file_name: state.decryptFile.name,
        file_b64: fileB64,
        key_text: keyText,
      });

      state.lastDecrypted = data;
      $("dec-name").textContent = data.decrypted_name;
      $("dec-size").textContent = formatBytes(data.decrypted_size);
      $("dec-sha256").textContent = data.sha256;

      if (data.text_preview !== null) {
        $("dec-preview").textContent = data.text_preview;
        showEl("dec-preview-wrap");
      } else {
        hideEl("dec-preview-wrap");
      }

      showEl("decrypt-result");
      showStatus("decrypt-status", "Decryption successful! No tampering detected.", "success");
    } catch (err) {
      showStatus("decrypt-status", `${err.message} (No corrupted file was produced.)`, "error");
    }
  });

  $("btn-download-dec").addEventListener("click", () => {
    if (!state.lastDecrypted) return;
    downloadBase64(state.lastDecrypted.decrypted_b64, state.lastDecrypted.decrypted_name);
  });

  // --- Tab 4: Verify ---
  setupDropzone("verify-first-dropzone", "verify-first-input", "verify-first-meta", (file) => {
    state.verifyFirstFile = file;
    hideEl("verify-status");
  });

  setupDropzone("verify-second-dropzone", "verify-second-input", "verify-second-meta", (file) => {
    state.verifySecondFile = file;
    hideEl("verify-status");
  });

  $("btn-verify").addEventListener("click", async () => {
    if (!state.verifyFirstFile || !state.verifySecondFile) {
      showStatus("verify-status", "Please select both files to compare.", "error");
      return;
    }

    hideEl("verify-result");
    showStatus("verify-status", "Computing SHA-256 digests...", "info");

    try {
      const [firstB64, secondB64] = await Promise.all([
        fileToBase64(state.verifyFirstFile),
        fileToBase64(state.verifySecondFile),
      ]);
      const data = await apiPost("/api/verify", {
        first_name: state.verifyFirstFile.name,
        first_b64: firstB64,
        second_name: state.verifySecondFile.name,
        second_b64: secondB64,
      });

      $("verify-hash-1-label").textContent =
        data.mode === "sidecar" ? "Expected SHA-256 (from .sha256)" : "Original File SHA-256";
      $("verify-hash-1").textContent = data.expected_hash;
      $("verify-hash-2").textContent = data.actual_hash;

      const pill = $("verify-pill");
      if (data.match) {
        pill.textContent = "PASS";
        pill.className = "pill pill-pass";
        $("verify-badge-text").textContent = "Files Match Byte-for-Byte!";
        showStatus("verify-status", "Integrity verified: SHA-256 checksums match identically.", "success");
      } else {
        pill.textContent = "FAIL";
        pill.className = "pill pill-fail";
        $("verify-badge-text").textContent = "Checksums Do Not Match";
        showStatus("verify-status", "Warning: files differ or the file has been modified/corrupted.", "error");
      }
      showEl("verify-result");
    } catch (err) {
      showStatus("verify-status", err.message, "error");
    }
  });

  // --- Tab 5: Live Demo ---
  $("btn-run-demo").addEventListener("click", async () => {
    hideEl("demo-steps");
    showStatus("demo-status", "Running full end-to-end encryption demo on backend...", "info");

    try {
      const data = await apiPost("/api/demo");
      $("demo-orig-meta").textContent = `(${data.sample_name}, ${formatBytes(data.original_size)})`;
      $("demo-orig-text").textContent = data.original_text;
      $("demo-key").textContent = data.key_text;
      $("demo-enc-meta").textContent = `(${data.encrypted_name}, ${formatBytes(data.encrypted_size)})`;
      $("demo-ciphertext").textContent = `${data.ciphertext_preview}...`;
      $("demo-dec-meta").textContent = `(${data.decrypted_name}, ${formatBytes(data.decrypted_size)})`;
      $("demo-restored-text").textContent = data.restored_text;
      $("demo-hash-orig").textContent = data.original_hash;
      $("demo-hash-dec").textContent = data.decrypted_hash;

      const pill = $("demo-pill");
      pill.textContent = data.match ? "PASS" : "FAIL";
      pill.className = data.match ? "pill pill-pass" : "pill pill-fail";

      showEl("demo-steps");
      showStatus("demo-status", "Demo complete! Original content restored identically (SHA-256 matched).", "success");
    } catch (err) {
      showStatus("demo-status", err.message, "error");
    }
  });
})();
