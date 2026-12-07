/*
 * test_app_pure_functions.js
 * =============================
 * Tests the pure functions in app.js (those independent of DOM/fetch)
 * directly under Node.js. This applies the ADR 0011 principle of
 * separating framework I/O from pure logic to the frontend, allowing
 * part of the dashboard logic to be tested without a browser.
 *
 * Run with: node tests/dashboard/test_app_pure_functions.js
 */

const path = require("path");
const { riskColor, buildGraphData, formatConfidence, sortRiskScoresDescending } = require(
  path.join(__dirname, "..", "..", "src", "sentinelpath", "static", "dashboard", "app.js")
);

let passed = 0;
let failed = 0;

function assert(condition, message) {
  if (condition) {
    passed += 1;
  } else {
    failed += 1;
    console.log(`FAIL: ${message}`);
  }
}

// --- riskColor ---
assert(riskColor(80) === "#ff6666", "riskColor(80) should be red");
assert(riskColor(45) === "#ffe766", "riskColor(45) should be yellow");
assert(riskColor(10) === "#8ec843", "riskColor(10) should be green");
assert(riskColor(60) === "#ff6666", "riskColor(60) boundary should be red (>=60)");
assert(riskColor(30) === "#ffe766", "riskColor(30) boundary should be yellow (>=30)");

// --- formatConfidence ---
assert(formatConfidence(0.5) === "0.50", "formatConfidence(0.5) should be '0.50'");
assert(formatConfidence(null) === "N/A", "formatConfidence(null) should be 'N/A' (see ADR 0010)");
assert(formatConfidence(undefined) === "N/A", "formatConfidence(undefined) should be 'N/A'");
assert(formatConfidence(0) === "0.00", "formatConfidence(0) should be '0.00' (do not confuse 0 with null)");

// --- sortRiskScoresDescending ---
const unsorted = [{ score: 10 }, { score: 90 }, { score: 50 }];
const sorted = sortRiskScoresDescending(unsorted);
assert(sorted[0].score === 90 && sorted[1].score === 50 && sorted[2].score === 10, "sortRiskScoresDescending should return descending scores");
assert(unsorted[0].score === 10, "sortRiskScoresDescending should not mutate the input array");

// --- buildGraphData ---
const sampleReport = {
  target_node: "host-a",
  risk_scores: [
    { target_node: "host-b", technique_id: "T1021.001", probability: 0.75, score: 53.4 },
    { target_node: "host-c", technique_id: "T1078", probability: 0.25, score: 15.8 },
  ],
};
const graph = buildGraphData(sampleReport);
assert(graph.nodes.length === 3, "buildGraphData should produce 3 nodes (host-a, host-b, host-c)");
assert(graph.edges.length === 2, "buildGraphData should produce 2 edges");
assert(graph.edges[0].from === "host-a" && graph.edges[0].to === "host-b", "first edge should be host-a -> host-b");
assert(graph.edges[0].label.includes("T1021.001"), "edge label should include the technique ID");
assert(graph.edges[0].label.includes("75"), "edge label should include the probability percentage");

const sourceNode = graph.nodes.find((n) => n.id === "host-a");
assert(sourceNode.color === "#ff9d4d", "source node should have a different color (orange)");

const destNode = graph.nodes.find((n) => n.id === "host-b");
assert(destNode.color === "#4fa3ff", "destination nodes should be blue");

// Empty risk_scores case (isolated start_node — see orchestrator test).
const emptyReport = { target_node: "host-x", risk_scores: [] };
const emptyGraph = buildGraphData(emptyReport);
assert(emptyGraph.nodes.length === 1, "source node should remain even with empty risk_scores");
assert(emptyGraph.edges.length === 0, "there should be no edges for empty risk_scores");

console.log(`--- ${passed} passed, ${failed} failed ---`);
process.exit(failed > 0 ? 1 : 0);
