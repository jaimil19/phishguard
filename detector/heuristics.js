export function urlHeuristics(url) {
  let score = 0;
  let reasons = [];

  const parsed = new URL(url);
  const hostname = parsed.hostname;

  // IP address instead of domain
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    score += 30;
    reasons.push("IP address used instead of domain");
  }

  // suspicious characters
  if (url.includes("@")) {
    score += 20;
    reasons.push("URL contains '@'");
  }

  // too many subdomains
  const dots = hostname.split(".").length - 1;
  if (dots > 3) {
    score += 15;
    reasons.push("Too many subdomains");
  }

  // long URL
  if (url.length > 75) {
    score += 10;
    reasons.push("Unusually long URL");
  }

  // suspicious TLD
  const badTlds = ["zip", "xyz", "top", "tk", "click"];
  const tld = hostname.split(".").pop();
  if (badTlds.includes(tld)) {
    score += 20;
    reasons.push("Suspicious top-level domain");
  }

  return { score, reasons };
}
