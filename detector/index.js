import { urlHeuristics } from "./heuristics.js";

export function runDetectors(context) {
  let totalScore = 0;
  let reasons = [];

  const urlResult = urlHeuristics(context.url);
  totalScore += urlResult.score;
  reasons.push(...urlResult.reasons);

  return { totalScore, reasons };
}
