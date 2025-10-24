// background.js
function isSuspiciousUrl(url) {
  const tunnelingServices = ["trycloudflare.com", "ngrok.io", "localtunnel.me", "serveo.net", "bore.pub", "000webhost.com", "freehosting.com", "infinityfree.net"];
  const suspiciousTLDs = ["icu", "xyz", "top", "cf", "gq", "ml", "tk", "info", "online", "site"];
  const urlShorteners = ["bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly"];
  
  const safeDomains = ["iqoption.com", "simplilearn.com", "microsoft.com"];
  const safeTLDs = ["gov", "gov.in", "edu", "mil"]; // ✅ NEW whitelist

  let score = 0;
  let reasons = [];

  try {
    const parsed = new URL(url);
    const hostname = parsed.hostname.toLowerCase();
    const tld = hostname.split(".").slice(-2).join("."); // capture gov.in
    const path = parsed.pathname;
    const hash = parsed.hash;
    const hostnameParts = hostname.split(".");

    // ✅ Safe TLD override
    if (safeTLDs.some(safe => hostname.endsWith(safe))) {
      return { score: 0, reasons: [] };
    }

    // ✅ Safe domain override
    if (safeDomains.some(domain => hostname === domain || hostname.endsWith('.' + domain))) {
      return { score: 0, reasons: [] };
    }

    // Known tunneling services
    if (tunnelingServices.some(service => hostname.includes(service))) {
      score += 50;
      reasons.push("Known tunneling service detected");
    }

    // Multiple subdomains
    if (hostnameParts.length > 3) {
      score += 25;
      reasons.push("Excessive subdomains");
    }

    // Random-looking domain (must mix letters + numbers)
    const mainDomain = hostnameParts[hostnameParts.length - 2];
    if (mainDomain && /^[a-z0-9]{12,}$/.test(mainDomain) && /\d/.test(mainDomain)) {
      score += 30;
      reasons.push("Random-looking domain name");
    }

    // Random-looking subdomains
    for (const part of hostnameParts.slice(0, -1)) {
      if (/^[a-z0-9]{8,}$/.test(part) && /\d/.test(part)) {
        score += 20;
        reasons.push(`Random-looking subdomain: ${part}`);
        break;
      }
    }

    // Hyphens or numbers in subdomains
    for (const part of hostnameParts.slice(0, -1)) {
      if ((part.match(/-/g) || []).length > 2 || /\d{3,}/.test(part)) {
        score += 15;
        reasons.push(`Suspicious subdomain: ${part}`);
        break;
      }
    }

    // IP-like subdomains
    for (const part of hostnameParts.slice(0, -1)) {
      if (/^\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3}$/.test(part)) {
        score += 35;
        reasons.push(`IP-like subdomain: ${part}`);
        break;
      }
    }

    // Random-looking path segments
    if (/\/[a-zA-Z0-9]{15,}([\/?]|$)/.test(path)) {
      score += 20;
      reasons.push("Random-looking path segments");
    }

    // Suspicious path patterns
    if (/\/index\/login/.test(path)) {
      score += 30;
      reasons.push("Suspicious path pattern: /index/login");
    }

    // Random-looking paths with special characters
    if (/\/[a-zA-Z0-9]{10,}\.\.\.$/.test(path)) {
      score += 25;
      reasons.push("Random path with trailing dots");
    }

    // Suspicious hash fragments
    if (/#\/pages\/mine\/login/.test(hash)) {
      score += 30;
      reasons.push("Suspicious hash fragment: /pages/mine/login");
    }

    // IP address in hostname
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
      score += 45;
      reasons.push("IP address in hostname");
    }

    // Very long domain
    if (hostname.length > 50) {
      score += 20;
      reasons.push("Very long domain name");
    }

    // Too many hyphens
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount > 3) {
      score += 25;
      reasons.push("Too many hyphens in domain");
    }

    // URL contains encoding
    if (url.includes('%')) {
      score += 20;
      reasons.push("URL contains encoding");
    }

    // Very long query string
    if (parsed.search.length > 150) {
      score += 20;
      reasons.push("Very long query string");
    }

    // URL shortener
    if (urlShorteners.includes(hostname)) {
      score += 40;
      reasons.push("URL shortener detected");
    }

    // Non-standard port
    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
      score += 20;
      reasons.push(`Non-standard port: ${parsed.port}`);
    }

    // Domain contains numbers
    if (/\d/.test(hostname) && !/cdn\d+/.test(hostname)) {
      score += 15;
      reasons.push("Domain contains numbers");
    }

    return { score, reasons };
  } catch {
    return { score: 100, reasons: ["Invalid URL format"] };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg.type === "scanUrl") {
    const result = isSuspiciousUrl(msg.url);
    sendResponse({ success: true, ...result });
  }
  return true;
});
