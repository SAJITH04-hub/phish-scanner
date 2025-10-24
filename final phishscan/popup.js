const resultEl = document.getElementById("result");
const currentUrlEl = document.getElementById("currentUrl");

function displayResult(url, score, reasons) {
  resultEl.innerHTML = `
    <p><strong>URL:</strong> ${url}</p>
    ${
      reasons.length > 0
        ? `<p class="bad">⚠️ Suspicious site detected!</p>`
        : `<p class="good">✅ Safe</p>`
    }
    <ul>${reasons.map(r => `<li>${r}</li>`).join("")}</ul>
  `;
}

// Load current tab URL on popup open
document.addEventListener("DOMContentLoaded", async () => {
  let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab?.url) {
    currentUrlEl.textContent = `Current Tab URL: ${tab.url}`;
  } else {
    currentUrlEl.textContent = "No active tab URL found.";
  }
});

// Scan current active tab
document.getElementById("scanTab").addEventListener("click", async () => {
  let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url) {
    resultEl.innerHTML = "<p class='bad'>No active tab URL found.</p>";
    return;
  }
  chrome.runtime.sendMessage({ type: "scanUrl", url: tab.url }, (res) => {
    if (res?.success) {
      displayResult(tab.url, res.score, res.reasons);
    } else {
      resultEl.innerHTML = "<p class='bad'>Error scanning tab.</p>";
    }
  });
});
