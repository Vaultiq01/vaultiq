(function () {
  const statusBadge = document.getElementById("statusBadge");
  const setupPanel = document.getElementById("setupPanel");
  const lockedPanel = document.getElementById("lockedPanel");
  const vaultPanel = document.getElementById("vaultPanel");
  const searchInput = document.getElementById("searchInput");
  const domainHint = document.getElementById("domainHint");
  const itemsList = document.getElementById("itemsList");
  const emptyState = document.getElementById("emptyState");
  const toastEl = document.getElementById("toast");
  const extIdText = document.getElementById("extIdText");

  let activeTab = null;
  let activeDomain = "";

  extIdText.textContent = chrome.runtime.id;

  function showToast(text) {
    toastEl.textContent = text;
    toastEl.classList.remove("hidden");
    setTimeout(() => toastEl.classList.add("hidden"), 2500);
  }

  function showOnly(panel) {
    setupPanel.classList.add("hidden");
    lockedPanel.classList.add("hidden");
    vaultPanel.classList.add("hidden");
    if (panel) panel.classList.remove("hidden");
  }

  function sendNative(nativeRequest) {
    return new Promise((resolve) => {
      let settled = false;
      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          resolve({ ok: false, nativeError: "Timeout connecting to Vaultiq desktop bridge" });
        }
      }, 2500);

      try {
        chrome.runtime.sendNativeMessage("com.vaultiq.app", nativeRequest, (resp) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          if (chrome.runtime.lastError) {
            resolve({
              ok: false,
              nativeError: chrome.runtime.lastError.message || "Native host unavailable"
            });
            return;
          }
          resolve(resp || { ok: false, nativeError: "Empty response from Vaultiq" });
        });
      } catch (err) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve({ ok: false, nativeError: (err && err.message) || "Native call failed" });
        }
      }
    });
  }

  async function detectActiveTab() {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    activeTab = tabs && tabs[0] ? tabs[0] : null;
    if (activeTab && activeTab.url) {
      try {
        const u = new URL(activeTab.url);
        activeDomain = (u.hostname || "").replace(/^www\./i, "");
      } catch {
        activeDomain = "";
      }
    }
  }

  async function copyText(val, label) {
    if (!val) return;
    await navigator.clipboard.writeText(val);
    showToast(`${label} kopierat`);
  }

  async function autofillEntry(item) {
    if (!activeTab || !activeTab.id) {
      showToast("Ingen aktiv flik.");
      return;
    }

    try {
      await chrome.scripting.executeScript({
        target: { tabId: activeTab.id, allFrames: true },
        files: ["content.js"]
      });

      const result = await chrome.tabs.sendMessage(activeTab.id, {
        action: "vaultiq_fill",
        entryType: item.entryType,
        username: item.username,
        password: item.password,
        cardHolderName: item.cardHolderName,
        cardNumber: item.cardNumber,
        cardExpiry: item.cardExpiry,
        cardCvv: item.cardCvv
      });

      if (result && result.filledCount > 0) {
        showToast(`Fyllde i ${result.filledCount} fält`);
      } else {
        showToast("Hittade inga matchande fält på sidan");
      }
    } catch (err) {
      showToast("Kan inte fylla i på denna sida");
    }
  }

  function renderItems(items) {
    itemsList.innerHTML = "";
    if (!items || items.length === 0) {
      emptyState.classList.remove("hidden");
      return;
    }
    emptyState.classList.add("hidden");

    for (const item of items) {
      const card = document.createElement("div");
      card.className = "item-card";

      const isCard = item.entryType === "Card";
      const subText = isCard
        ? [item.cardNumberMasked, item.cardExpiry].filter(Boolean).join(" • ") || item.cardHolderName || "-"
        : item.username || item.url || "-";

      const top = document.createElement("div");
      top.className = "item-top";

      const info = document.createElement("div");
      info.style.minWidth = "0";
      const tEl = document.createElement("div");
      tEl.className = "item-title";
      tEl.textContent = (item.isFavorite ? "★ " : "") + (item.title || "(Untitled)");
      const sEl = document.createElement("div");
      sEl.className = "item-sub";
      sEl.textContent = subText;
      info.appendChild(tEl);
      info.appendChild(sEl);
      top.appendChild(info);

      const actions = document.createElement("div");
      actions.className = "item-actions";

      const fillBtn = document.createElement("button");
      fillBtn.className = "btn btn-primary btn-sm";
      fillBtn.textContent = "Fyll i";
      fillBtn.addEventListener("click", () => autofillEntry(item));
      actions.appendChild(fillBtn);

      if (isCard) {
        if (item.cardNumber) {
          const b = document.createElement("button");
          b.className = "btn btn-secondary btn-sm";
          b.textContent = "Kortnr";
          b.addEventListener("click", () => copyText(item.cardNumber, "Kortnummer"));
          actions.appendChild(b);
        }
        if (item.cardCvv) {
          const b = document.createElement("button");
          b.className = "btn btn-secondary btn-sm";
          b.textContent = "CVV";
          b.addEventListener("click", () => copyText(item.cardCvv, "CVV"));
          actions.appendChild(b);
        }
      } else {
        if (item.username) {
          const b = document.createElement("button");
          b.className = "btn btn-secondary btn-sm";
          b.textContent = "Användare";
          b.addEventListener("click", () => copyText(item.username, "Användarnamn"));
          actions.appendChild(b);
        }
        if (item.password) {
          const b = document.createElement("button");
          b.className = "btn btn-secondary btn-sm";
          b.textContent = "Lösenord";
          b.addEventListener("click", () => copyText(item.password, "Lösenord"));
          actions.appendChild(b);
        }
        if (item.totpCode) {
          const b = document.createElement("button");
          b.className = "btn btn-cyan btn-sm";
          b.textContent = `2FA: ${item.totpCode}`;
          b.addEventListener("click", () => copyText(item.totpCode, "2FA-kod"));
          actions.appendChild(b);
        }
      }

      card.appendChild(top);
      card.appendChild(actions);
      itemsList.appendChild(card);
    }
  }

  const setupDescEl = document.getElementById("setupDesc");

  async function loadSearch(query) {
    const resp = await sendNative({
      action: "search",
      domain: activeDomain,
      query: query || ""
    });

    if (resp.nativeError || resp.appNotRunning || resp.disabled) {
      statusBadge.textContent = resp.appNotRunning ? "Appen stängd" : "Ej ansluten";
      statusBadge.className = "badge warn";
      if (resp.nativeError) {
        setupDescEl.textContent = `Status: ${resp.nativeError}`;
      }
      showOnly(setupPanel);
      return;
    }

    if (resp.locked || resp.unlocked === false) {
      statusBadge.textContent = "Låst";
      statusBadge.className = "badge warn";
      showOnly(lockedPanel);
      return;
    }

    statusBadge.textContent = "Upplåst";
    statusBadge.className = "badge ok";
    domainHint.textContent = activeDomain
      ? `Aktiv sajt: ${activeDomain}`
      : "Alla sparade konton & betalkort";
    showOnly(vaultPanel);
    renderItems(resp.items || []);
  }

  async function boot() {
    await detectActiveTab();
    const ping = await sendNative({ action: "ping" });

    if (ping.nativeError || ping.appNotRunning || ping.disabled) {
      statusBadge.textContent = ping.disabled ? "Avstängd i Vaultiq" : (ping.appNotRunning ? "Appen stängd" : "Ej ansluten");
      statusBadge.className = "badge warn";
      if (ping.nativeError) {
        setupDescEl.textContent = `Status: ${ping.nativeError}`;
      }
      showOnly(setupPanel);
      return;
    }

    if (!ping.unlocked) {
      statusBadge.textContent = "Låst";
      statusBadge.className = "badge warn";
      showOnly(lockedPanel);
      return;
    }

    await loadSearch("");
  }

  document.getElementById("copyExtIdBtn").addEventListener("click", async () => {
    await navigator.clipboard.writeText(chrome.runtime.id);
    showToast("Extension ID kopierat");
  });

  document.getElementById("retryBtn").addEventListener("click", async () => {
    const btn = document.getElementById("retryBtn");
    btn.disabled = true;
    btn.textContent = "Ansluter...";
    statusBadge.textContent = "Ansluter...";
    await boot();
    btn.textContent = "Anslut till Vaultiq";
    btn.disabled = false;
    if (!setupPanel.classList.contains("hidden")) {
      showToast(setupDescEl.textContent || "Kunde inte ansluta");
    }
  });
  document.getElementById("refreshLockedBtn").addEventListener("click", boot);
  document.getElementById("openAppBtn").addEventListener("click", async () => {
    await sendNative({ action: "unlock_prompt" });
  });

  let debounce = null;
  searchInput.addEventListener("input", () => {
    clearTimeout(debounce);
    debounce = setTimeout(() => loadSearch(searchInput.value), 120);
  });

  boot().catch((err) => showToast(err?.message || "Init error"));
})();
