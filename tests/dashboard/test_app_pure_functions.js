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
const { readFileSync } = require("fs");
const {
  riskColor,
  formatProbability,
  formatRiskScore,
  buildGraphData,
  getPredictedDestinations,
  getGraphDestinationLimit,
  createGraphDisplayController,
  formatConfidence,
  sortRiskScoresDescending,
  selectLanlPayloadSubset,
  formatApiError,
  normalizeMinimumScore,
  filterRiskScores,
  paginateRiskScores,
} = require(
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

// --- numerical display formatting ---
assert(formatProbability(0.002480566) === "0.2481%", "small LANL probability should display as a four-decimal percentage");
assert(formatProbability(0.68) === "68.0000%", "normal demo probability should display as a four-decimal percentage");
assert(formatRiskScore(0.093021224) === "0.093021", "LANL risk score should display with six decimal places");
assert(formatRiskScore(0.002761) === "0.002761", "small positive LANL risk score should not display as 0.0");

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

// --- minimum-score filtering ---
const lanlRiskScores = [
  { score: 0.002761235724950076 },
  { score: 0.09302122444079872 },
  { score: 0.00037235334382414105 },
];
const visibleLanlScores = filterRiskScores(lanlRiskScores);
assert(visibleLanlScores.length === 3, "default minimum should show all positive LANL scores below 1");
assert(visibleLanlScores[0].score === 0.09302122444079872, "default filter should preserve original score values exactly");
assert(
  visibleLanlScores.map((item) => item.score).join(",") ===
    "0.09302122444079872,0.002761235724950076,0.00037235334382414105",
  "filtered results should remain sorted by descending score"
);
assert(filterRiskScores(lanlRiskScores, 0.01).length === 1, "minimum-score filter should retain only scores at or above the selected minimum");
assert(filterRiskScores(lanlRiskScores, 0.09302122444079872).length === 1, "minimum-score filter should include a score equal to the threshold");
const nearEqualScores = [{ score: 0.00037241 }, { score: 0.00037249 }];
assert(
  filterRiskScores(nearEqualScores)[0].score === 0.00037249,
  "risk-score sorting should compare the original values even when their displayed values round equally"
);
assert(
  filterRiskScores(nearEqualScores, 0.00037245).length === 1
    && filterRiskScores(nearEqualScores, 0.00037245)[0].score === 0.00037249,
  "minimum-score filtering should compare original unrounded values"
);
assert(
  paginateRiskScores(filterRiskScores(lanlRiskScores, 0), 1, 2).items.map((item) => item.score).join(",") ===
    "0.09302122444079872,0.002761235724950076",
  "LANL filtering should feed sorted scores into pagination without changing their values"
);
assert(filterRiskScores([], 0).length === 0, "empty risk-score results should remain empty");
assert(normalizeMinimumScore("not-a-number") === 0, "invalid minimum-score input should fall back to zero");
assert(normalizeMinimumScore(-1) === 0, "negative minimum-score input should fall back to zero");

const normalDemoScores = [{ score: 20.45825489696859 }, { score: 48.11268791414267 }];
assert(
  filterRiskScores(normalDemoScores).map((item) => item.score).join(",") ===
    "48.11268791414267,20.45825489696859",
  "default minimum should preserve and sort normal demo scores"
);

// --- pagination ---
const paginatedScores = Array.from({ length: 25 }, (_, index) => ({ score: 25 - index }));
const firstPage = paginateRiskScores(paginatedScores, 1, 10);
assert(firstPage.items.length === 10, "pagination should return at most the requested page size");
assert(firstPage.page === 1 && firstPage.totalPages === 3, "pagination should report the first page and total page count");
assert(firstPage.items[0].score === 25 && firstPage.items[9].score === 16, "first page should preserve descending order");
const lastPage = paginateRiskScores(paginatedScores, 3, 10);
assert(lastPage.items.length === 5 && lastPage.items[0].score === 5, "last page should contain only the remaining records");
assert(paginateRiskScores(paginatedScores, 99, 10).page === 3, "page numbers above the range should clamp to the last page");
assert(paginateRiskScores(paginatedScores, 0, 10).page === 1, "page numbers below the range should clamp to the first page");
assert(paginateRiskScores(paginatedScores, "invalid", 10).page === 1, "invalid page values should fall back to the first page");
const emptyPage = paginateRiskScores([], 1, 10);
assert(emptyPage.items.length === 0 && emptyPage.page === 0 && emptyPage.totalPages === 0, "empty results should report page 0 of 0");
const invalidPageSize = paginateRiskScores(paginatedScores, 1, 0);
assert(invalidPageSize.pageSize === 10 && invalidPageSize.items.length === 10, "invalid page size should fall back to 10");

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
assert(graph.edges[0].label === "T1021.001 (75.0000%)", "edge label should include the formatted probability percentage");
assert(graph.edges.length === new Set(graph.edges.map((edge) => edge.to)).size, "graph should have only one edge per predicted destination");
assert(graph.totalDestinations === 2 && graph.displayedDestinations === 2, "graph should show all destinations when fewer than seven are predicted");

const smallProbabilityGraph = buildGraphData({
  target_node: "source",
  risk_scores: [
    { target_node: "host-z", technique_id: "T1021.002", probability: 0.002480566, score: 0.093021224 },
    { target_node: "host-z", technique_id: "T1021.003", probability: 0.000883595, score: 0.033134829 },
  ],
});
assert(smallProbabilityGraph.edges.length === 1, "duplicate source-destination predictions should render as one edge");
assert(smallProbabilityGraph.edges[0].label === "T1021.002 (0.2481%)", "highest-risk prediction should supply the representative technique and probability");
assert(smallProbabilityGraph.edges[0].smooth === false, "graph edges should be straight rather than curved");
assert(smallProbabilityGraph.edges[0].width === 1.2, "graph edges should use a thin consistent width");

const manyDestinationRecords = Array.from({ length: 20 }, (_, index) => ({
  target_node: `host-${index}`,
  technique_id: `T${index}`,
  probability: 0.01 * (index + 1),
  score: 120 - index,
}));
manyDestinationRecords.push(
  ...Array.from({ length: 10 }, (_, index) => ({
    target_node: "host-0",
    technique_id: `T_DUP_${index}`,
    probability: 0.001,
    score: 119 - index * 0.1,
  }))
);
const graphReport = {
  target_node: "source",
  known_hosts: ["known-only"],
  events: [{ target_host: "observed-only" }],
  risk_scores: manyDestinationRecords,
};
const originalRiskScores = JSON.stringify(graphReport.risk_scores);
const discoveredDestinations = getPredictedDestinations(graphReport);
assert(discoveredDestinations.length === 20, "destination discovery should use unique predicted risk-score targets");
assert(!discoveredDestinations.some((item) => ["known-only", "observed-only"].includes(item.target_node)), "known and observed hosts without predictions should not be treated as predicted destinations");
const initialGraph = buildGraphData(graphReport);
assert(initialGraph.edges.length === 7, "initial graph should display at most seven unique predicted destinations");
assert(new Set(initialGraph.edges.map((edge) => edge.to)).size === 7, "initial graph limit should count unique destinations, not prediction records");
assert(
  initialGraph.edges.map((edge) => edge.to).join(",") ===
    Array.from({ length: 7 }, (_, index) => `host-${index}`).join(","),
  "graph should rank destinations by their maximum individual risk score"
);
assert(initialGraph.nodes.some((node) => node.id === "source"), "graph should always include the starting host");
assert(initialGraph.edges[0].label === "T0 (1.0000%)", "duplicate records should not replace the destination's highest-risk representative");
assert(getGraphDestinationLimit("more", 7, 20) === 14, "Show More should progressively add seven destinations");
assert(getGraphDestinationLimit("all", 14, 20) === 20, "Show All should include every unique predicted destination");
assert(getGraphDestinationLimit("top7", 20, 20) === 7, "Show Top 7 should restore the initial destination limit");

const fetchBeforeGraphControls = global.fetch;
let graphControlFetchCount = 0;
global.fetch = () => { graphControlFetchCount += 1; };
try {
  const graphController = createGraphDisplayController(graphReport);
  assert(graphController.getView().displayedDestinations === 7, "graph controller should start with the top seven");
  assert(graphController.showMore().displayedDestinations === 14, "Show More should render the next seven without a new report");
  assert(graphController.showAll().displayedDestinations === 20, "Show All should render every predicted destination");
  assert(graphController.showTop7().displayedDestinations === 7, "Show Top 7 should restore the initial view");
  assert(graphControlFetchCount === 0, "graph display controls should not make backend requests");
} finally {
  global.fetch = fetchBeforeGraphControls;
}
assert(JSON.stringify(graphReport.risk_scores) === originalRiskScores, "graph display changes should leave all risk-table records unchanged");
assert(
  getGraphDestinationLimit("top7", 4, 4) === 4,
  "initial display should include every destination when fewer than seven exist"
);

const sourceNode = graph.nodes.find((n) => n.id === "host-a");
assert(sourceNode.color === "#ff9d4d", "source node should have a different color (orange)");

const destNode = graph.nodes.find((n) => n.id === "host-b");
assert(destNode.color === "#4fa3ff", "destination nodes should be blue");

// Empty risk_scores case (isolated start_node — see orchestrator test).
const emptyReport = { target_node: "host-x", risk_scores: [] };
const emptyGraph = buildGraphData(emptyReport);
assert(emptyGraph.nodes.length === 1, "source node should remain even with empty risk_scores");
assert(emptyGraph.edges.length === 0, "there should be no edges for empty risk_scores");

// --- selectLanlPayloadSubset: exercise the complete bundled LANL payload ---
const lanlPayloadPath = path.join(
  __dirname,
  "..",
  "..",
  "src",
  "sentinelpath",
  "static",
  "dashboard",
  "lanl_demo_payload.json"
);
const lanlPayload = JSON.parse(readFileSync(lanlPayloadPath, "utf8"));
const originalEventCount = lanlPayload.events.length;
const lanlSubset = selectLanlPayloadSubset(lanlPayload);
const relationGroupKey = (event) => JSON.stringify([
  event.source_host,
  event.target_host ?? null,
  event.source,
  event.mitre_technique_id ?? null,
  event.metadata?.outcome ?? null,
]);
const originalRelationGroups = new Set(lanlPayload.events.map(relationGroupKey));
const selectedRelationGroups = new Set(lanlSubset.events.map(relationGroupKey));
assert(lanlPayload.events.length === originalEventCount, "LANL subset selection should not mutate the original payload");
assert(lanlSubset.events.length <= 1000, "LANL subset should respect the API event limit");
assert(lanlSubset.events.length === 1000, "large LANL payload should fill the available event budget");
assert(selectedRelationGroups.size === originalRelationGroups.size, "LANL subset should preserve every distinct relationship/technique group");
assert(lanlSubset.events.some((event) => event.source_host === lanlSubset.start_node), "LANL subset should preserve outgoing start-node events");
assert(lanlSubset.known_hosts.includes(lanlSubset.start_node), "known_hosts should include start_node");
assert(
  lanlSubset.events.every((event) =>
    event.timestamp >= lanlSubset.feature_window_start && event.timestamp < lanlSubset.feature_window_end
  ),
  "selected LANL timestamps should remain inside the feature window"
);
assert(
  lanlSubset.feature_window_start === lanlPayload.feature_window_start
    && lanlSubset.feature_window_end === lanlPayload.feature_window_end
    && lanlSubset.baseline_window_start === lanlPayload.baseline_window_start
    && lanlSubset.baseline_window_end === lanlPayload.baseline_window_end,
  "feature and baseline windows should be preserved"
);

// --- formatApiError ---
const validationError = formatApiError(422, JSON.stringify({
  detail: [{
    type: "too_long",
    loc: ["body", "events"],
    msg: "List should have at most 1000 items after validation",
  }],
}));
assert(validationError.includes("API error (422)"), "validation error should include the HTTP status");
assert(validationError.includes("body.events: List should have at most 1000 items after validation"), "validation error should include FastAPI detail and location");
assert(formatApiError(500, "upstream unavailable").includes("upstream unavailable"), "plain-text API errors should retain response details");

console.log(`--- ${passed} passed, ${failed} failed ---`);
process.exit(failed > 0 ? 1 : 0);
