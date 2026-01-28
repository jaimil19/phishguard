(function () {

  const THRESHOLD_WARN = 40;
  const THRESHOLD_BLOCK = 70;

  let SAFE_DOMAINS = new Set();

  // Load safe domain dataset
  fetch(chrome.runtime.getURL("data/safe_domains.json"))
    .then(res => res.json())
    .then(data => {
      SAFE_DOMAINS = new Set(data);
      runScan();
    })
    .catch(() => runScan());

  function runScan() {
    const hostname = window.location.hostname;

    // Dataset-based trust
    if (SAFE_DOMAINS.has(hostname)) {
      return;
    }

    // User trusted domains
    const trustedUserSites = JSON.parse(localStorage.getItem("pg_trusted") || "[]");
    if (trustedUserSites.includes(hostname)) {
      return;
    }

    const urlResult = urlHeuristics(window.location.href);
    const loginResult = detectLoginPage();

    const totalScore = urlResult.score + loginResult.score;
    const reasons = [...urlResult.reasons, ...loginResult.reasons];

    if (totalScore >= THRESHOLD_BLOCK) {
      showWarning("block", reasons);
    } else if (totalScore >= THRESHOLD_WARN) {
      showWarning("warn", reasons);
    }
  }

  function urlHeuristics(url) {
    let score = 0;
    let reasons = [];

    try {
      const parsed = new URL(url);
      const hostname = parsed.hostname;

      if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
        score += 30;
        reasons.push("This site uses an IP address instead of a domain name");
      }

      if (url.includes("@")) {
        score += 20;
        reasons.push("The URL contains unusual characters often used to obscure real domains");
      }

      const dots = hostname.split(".").length - 1;
      if (dots > 3) {
        score += 15;
        reasons.push("The domain contains an unusually high number of subdomains");
      }

      if (url.length > 75) {
        score += 10;
        reasons.push("The URL is unusually long, which is common in phishing attempts");
      }

      const badTlds = ["zip", "xyz", "top", "tk", "click"];
      const tld = hostname.split(".").pop();
      if (badTlds.includes(tld)) {
        score += 20;
        reasons.push("The domain uses a top-level domain frequently abused by attackers");
      }

    } catch (e) {}

    return { score, reasons };
  }

  function detectLoginPage() {
    let score = 0;
    let reasons = [];

    const passwordInputs = document.querySelectorAll('input[type="password"]');
    const emailInputs = document.querySelectorAll('input[type="email"], input[type="text"]');

    if (passwordInputs.length > 0) {
      score += 30;
      reasons.push("This site is requesting sensitive credentials");
    }

    if (emailInputs.length > 0 && passwordInputs.length > 0) {
      score += 20;
      reasons.push("Login form detected on a domain that is not widely recognized");
    }

    const suspiciousWords = [
      "verify","secure","account","update","confirm",
      "suspend","limited","authentication","sign in"
    ];

    const bodyText = document.body.innerText.toLowerCase();

    let keywordDetected = false;
    suspiciousWords.forEach(word => {
      if (bodyText.includes(word)) {
        keywordDetected = true;
      }
    });

    if (keywordDetected) {
      score += 10;
      reasons.push("The page uses language patterns commonly seen in phishing attacks");
    }

    return { score, reasons };
  }

  function showWarning(type, reasons) {
    const overlay = document.createElement("div");

    overlay.innerHTML = `
      <style>
        #pg-overlay {
          position: fixed;
          inset: 0;
          background: rgba(15, 23, 42, 0.92);
          z-index: 999999;
          display: flex;
          align-items: center;
          justify-content: center;
          font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        }

        .pg-card {
          background: #0f172a;
          color: white;
          border-radius: 16px;
          padding: 32px;
          max-width: 520px;
          width: 90%;
          box-shadow: 0 20px 40px rgba(0,0,0,0.4);
        }

        .pg-badge {
          display: inline-block;
          padding: 6px 12px;
          border-radius: 999px;
          font-size: 12px;
          font-weight: 600;
          margin-bottom: 16px;
        }

        .pg-badge.warn {
          background: rgba(234,179,8,0.15);
          color: #facc15;
        }

        .pg-badge.block {
          background: rgba(239,68,68,0.15);
          color: #f87171;
        }

        .pg-title {
          font-size: 22px;
          font-weight: 600;
          margin-bottom: 12px;
        }

        .pg-desc {
          font-size: 14px;
          color: #cbd5f5;
          margin-bottom: 20px;
        }

        .pg-list {
          background: #020617;
          border-radius: 8px;
          padding: 12px;
          margin-bottom: 24px;
          max-height: 140px;
          overflow-y: auto;
          font-size: 13px;
          color: #e5e7eb;
        }

        .pg-actions {
          display: flex;
          gap: 12px;
          justify-content: flex-end;
        }

        .pg-btn {
          border: none;
          border-radius: 8px;
          padding: 10px 16px;
          font-size: 14px;
          cursor: pointer;
          font-weight: 500;
        }

        .pg-btn.back {
          background: #1e293b;
          color: white;
        }

        .pg-btn.proceed {
          background: #2563eb;
          color: white;
        }
      </style>

      <div id="pg-overlay">
        <div class="pg-card">
          <div class="pg-badge ${type}">${type === "block" ? "HIGH RISK" : "SUSPICIOUS"}</div>
          <div class="pg-title">PhishGuard Security Warning</div>
          <div class="pg-desc">
            This website exhibits multiple indicators associated with phishing attacks.
          </div>

          <div class="pg-list">
            ${reasons.map(r => `• ${r}`).join("<br>")}
          </div>

          <div class="pg-actions">
            <button class="pg-btn back" id="pg-back">Go Back</button>
            <button class="pg-btn proceed" id="pg-proceed">Proceed Anyway</button>
          </div>
        </div>
      </div>
    `;

    document.body.appendChild(overlay);

    document.getElementById("pg-back").onclick = () => {
      window.history.back();
    };

    document.getElementById("pg-proceed").onclick = () => {
      const list = JSON.parse(localStorage.getItem("pg_trusted") || "[]");
      list.push(window.location.hostname);
      localStorage.setItem("pg_trusted", JSON.stringify(list));
      overlay.remove();
    };
  }

})();
