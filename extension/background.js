const NATIVE_HOST_ID = "com.vaultiq.app";

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || !message.nativeRequest) {
    return false;
  }

  chrome.runtime.sendNativeMessage(NATIVE_HOST_ID, message.nativeRequest, (response) => {
    if (chrome.runtime.lastError) {
      sendResponse({
        ok: false,
        nativeError: chrome.runtime.lastError.message || "Native host unavailable"
      });
      return;
    }
    sendResponse(response || { ok: false, nativeError: "Empty response" });
  });

  return true;
});
