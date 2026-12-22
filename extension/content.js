(() => {
  if (window.__vaultiqContentInjected) {
    return;
  }
  window.__vaultiqContentInjected = true;

  function setInputValue(el, value) {
    if (!el || !value) return false;
    el.focus();
    const proto = Object.getPrototypeOf(el);
    const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
    if (descriptor && typeof descriptor.set === "function") {
      descriptor.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    return true;
  }

  function isVisible(el) {
    if (!el || el.disabled || el.readOnly) return false;
    const style = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    return style.display !== "none" && style.visibility !== "hidden" && rect.width > 0 && rect.height > 0;
  }

  function scoreHint(el) {
    return [
      el.name || "",
      el.id || "",
      el.autocomplete || "",
      el.placeholder || "",
      el.getAttribute("aria-label") || ""
    ]
      .join(" ")
      .toLowerCase();
  }

  chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || msg.action !== "vaultiq_fill") {
      return false;
    }

    const inputs = Array.from(document.querySelectorAll("input")).filter(isVisible);
    let filledCount = 0;

    if (msg.entryType === "Card") {
      for (const el of inputs) {
        const hint = scoreHint(el);
        if (msg.cardNumber && /cc-number|cardnumber|card-number|kortnummer/.test(hint)) {
          if (setInputValue(el, msg.cardNumber)) filledCount++;
        } else if (msg.cardHolderName && /cc-name|cardholder|card-name|kortinnehavare/.test(hint)) {
          if (setInputValue(el, msg.cardHolderName)) filledCount++;
        } else if (msg.cardExpiry && /cc-exp|expiry|exp-date|utgång/.test(hint)) {
          if (setInputValue(el, msg.cardExpiry)) filledCount++;
        } else if (msg.cardCvv && /cc-csc|cvc|cvv|security-code/.test(hint)) {
          if (setInputValue(el, msg.cardCvv)) filledCount++;
        }
      }
      sendResponse({ filledCount });
      return true;
    }

    const pwInput = inputs.find((el) => el.type === "password");
    let userInput = inputs.find((el) => {
      const t = (el.type || "text").toLowerCase();
      if (t !== "text" && t !== "email" && t !== "tel") return false;
      const hint = scoreHint(el);
      return /user|email|login|account|identifier|användare/.test(hint);
    });

    if (!userInput && pwInput) {
      const pwIdx = inputs.indexOf(pwInput);
      for (let i = pwIdx - 1; i >= 0; i--) {
        const t = (inputs[i].type || "text").toLowerCase();
        if (t === "text" || t === "email") {
          userInput = inputs[i];
          break;
        }
      }
    }

    if (userInput && msg.username && setInputValue(userInput, msg.username)) {
      filledCount++;
    }
    if (pwInput && msg.password && setInputValue(pwInput, msg.password)) {
      filledCount++;
    }

    sendResponse({ filledCount });
    return true;
  });
})();
