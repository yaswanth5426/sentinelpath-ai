/*
 * app.js
 * ========
 * This file is intentionally divided into two sections:
 *   1. PURE FUNCTIONS (independent of the DOM, fetch, and browser) --
 *      these can be tested under Node.js (see
 *      tests/dashboard/test_app_pure_functions.js). This applies the
 *      ADR 0003/0011 principle of separating framework I/O from pure
 *      logic to frontend JavaScript.
 *   2. DOM/fetch CODE -- runs only in the browser and is not tested
 *      here (a headless browser tool is unavailable).
 */

// --- 1. PURE FUNCTIONS (testable) ---------------------------------

/**
 * Returns a color for a risk score (0-100): low=green, medium=yellow,
 * high=red. Uses the same color scheme as the variables in style.css
 * and JSONReporting.RISK_GRADIENT_COLORS in the backend.
 */
function riskColor(score) {
  if (score >= 60) return "#ff6666";
  if (score >= 30) return "#ffe766";
  return "#8ec843";
}

/** Formats an API probability (a decimal from 0 to 1) as a percentage. */
function formatProbability(probability) {
  return `${(probability * 100).toFixed(4)}%`;
}

/** Formats the original risk score without changing its numeric value. */
function formatRiskScore(score) {
  return score.toFixed(6);
}

/**
 * Converts a ReportResponse-like object from the API to the {nodes,
 * edges} format expected by vis-network.
 *
 * Nodes: the source host (target_node) and the highest-risk destinations.
 * Edges: one per unique source/destination pair, represented by that
 * destination's highest-risk prediction record.
 */
function getPredictedDestinations(report) {
  const highestRiskByDestination = new Map();
  for (const riskScore of report.risk_scores) {
    const current = highestRiskByDestination.get(riskScore.target_node);
    if (!current || riskScore.score > current.score) {
      highestRiskByDestination.set(riskScore.target_node, riskScore);
    }
  }
  return [...highestRiskByDestination.values()].sort((a, b) => b.score - a.score);
}

/** Choose a client-side graph display limit without requesting another report. */
function getGraphDestinationLimit(action, currentLimit, totalDestinations) {
  const initialLimit = Math.min(7, totalDestinations);
  if (action === "all") return totalDestinations;
  if (action === "top7") return initialLimit;
  if (action === "more") {
    return Math.min(totalDestinations, Math.max(initialLimit, currentLimit) + 7);
  }
  return Math.max(0, Math.min(totalDestinations, currentLimit));
}

function buildGraphData(report, destinationLimit = 7, predictedDestinations = getPredictedDestinations(report)) {
  const limit = Number.isFinite(destinationLimit)
    ? Math.max(0, Math.floor(destinationLimit))
    : predictedDestinations.length;
  const displayedDestinations = predictedDestinations.slice(0, limit);

  const nodeIds = new Set([report.target_node]);
  const edges = displayedDestinations.map((rs) => {
    nodeIds.add(rs.target_node);
    return {
      from: report.target_node,
      to: rs.target_node,
      label: `${rs.technique_id} (${formatProbability(rs.probability)})`,
      color: { color: riskColor(rs.score) },
      width: 1.2,
      smooth: false,
    };
  });

  const nodes = Array.from(nodeIds).map((id) => ({
    id,
    label: id,
    color: id === report.target_node ? "#ff9d4d" : "#4fa3ff",
  }));

  return {
    nodes,
    edges,
    totalDestinations: predictedDestinations.length,
    displayedDestinations: displayedDestinations.length,
  };
}

/** Client-side graph view state; it operates only on the existing report. */
function createGraphDisplayController(report) {
  const destinations = getPredictedDestinations(report);
  let limit = Math.min(7, destinations.length);
  const getView = () => ({
    graphData: buildGraphData(report, limit, destinations),
    totalDestinations: destinations.length,
    displayedDestinations: Math.min(limit, destinations.length),
  });

  return {
    getView,
    showMore() {
      limit = getGraphDestinationLimit("more", limit, destinations.length);
      return getView();
    },
    showAll() {
      limit = getGraphDestinationLimit("all", limit, destinations.length);
      return getView();
    },
    showTop7() {
      limit = getGraphDestinationLimit("top7", limit, destinations.length);
      return getView();
    },
  };
}

/**
 * baseline_confidence may be null (see ADR 0010). In that case, show
 * "N/A" rather than a potentially misleading value such as "0.00".
 */
function formatConfidence(confidence) {
  if (confidence === null || confidence === undefined) return "N/A";
  return confidence.toFixed(2);
}

/**
 * Select a deterministic, representative event subset without changing the
 * source payload. Every distinct source/target/source-type/technique/outcome
 * group receives one event first; remaining slots are allocated in proportion
 * to each group's remaining event count. Samples are spread across each
 * group's time range so the selected payload still covers the feature window.
 */
function selectLanlPayloadSubset(payload, maxEvents = 1000) {
  if (!payload || !Array.isArray(payload.events)) {
    throw new TypeError("LANL payload must contain an events array");
  }
  if (!Number.isInteger(maxEvents) || maxEvents < 1) {
    throw new RangeError("maxEvents must be a positive integer");
  }

  const windowStart = Date.parse(payload.feature_window_start);
  const windowEnd = Date.parse(payload.feature_window_end);
  if (!Number.isFinite(windowStart) || !Number.isFinite(windowEnd) || windowStart >= windowEnd) {
    throw new TypeError("LANL payload must contain a valid feature window");
  }

  const groupsByKey = new Map();
  payload.events.forEach((event, originalIndex) => {
    const timestamp = Date.parse(event.timestamp);
    if (!Number.isFinite(timestamp) || timestamp < windowStart || timestamp >= windowEnd) return;

    const key = JSON.stringify([
      event.source_host,
      event.target_host ?? null,
      event.source,
      event.mitre_technique_id ?? null,
      event.metadata?.outcome ?? null,
    ]);
    let group = groupsByKey.get(key);
    if (!group) {
      group = {
        items: [],
        priority: event.source_host === payload.start_node
          ? 0
          : event.target_host === payload.start_node ? 1 : 2,
      };
      groupsByKey.set(key, group);
    }
    group.items.push({ event, originalIndex, timestamp });
  });

  if (!groupsByKey.size) {
    throw new RangeError("No LANL events fall inside the configured feature window");
  }

  const groups = [...groupsByKey.values()];
  groups.sort((a, b) => a.priority - b.priority || a.items[0].originalIndex - b.items[0].originalIndex);
  const selectedGroups = groups.slice(0, maxEvents);
  const baseSelectionCount = selectedGroups.length;
  const extraCapacity = Math.min(
    maxEvents - baseSelectionCount,
    selectedGroups.reduce((total, group) => total + group.items.length - 1, 0),
  );
  const totalExtraEvents = selectedGroups.reduce(
    (total, group) => total + group.items.length - 1,
    0,
  );

  const allocations = selectedGroups.map((group) => {
    const availableExtras = group.items.length - 1;
    const exactShare = totalExtraEvents
      ? extraCapacity * availableExtras / totalExtraEvents
      : 0;
    const extra = Math.min(availableExtras, Math.floor(exactShare));
    return { group, quota: 1 + extra, remainder: exactShare - extra };
  });

  let allocatedCount = allocations.reduce((total, item) => total + item.quota, 0);
  const remainderOrder = [...allocations].sort(
    (a, b) => b.remainder - a.remainder || a.group.priority - b.group.priority,
  );
  for (const allocation of remainderOrder) {
    if (allocatedCount >= baseSelectionCount + extraCapacity) break;
    if (allocation.quota < allocation.group.items.length) {
      allocation.quota += 1;
      allocatedCount += 1;
    }
  }

  const selected = [];
  for (const { group, quota } of allocations) {
    const items = group.items.sort(
      (a, b) => a.timestamp - b.timestamp || a.originalIndex - b.originalIndex,
    );
    for (let i = 0; i < quota; i += 1) {
      const position = quota === 1
        ? Math.floor((items.length - 1) / 2)
        : Math.round(i * (items.length - 1) / (quota - 1));
      selected.push(items[position]);
    }
  }
  selected.sort((a, b) => a.originalIndex - b.originalIndex);

  const hostIds = new Set([payload.start_node]);
  for (const { event } of selected) {
    hostIds.add(event.source_host);
    if (event.target_host !== null && event.target_host !== undefined) {
      hostIds.add(event.target_host);
    }
  }
  const knownHosts = [...hostIds].sort();
  const assetCriticalityMap = Object.fromEntries(
    Object.entries(payload.asset_criticality_map || {}).filter(([host]) => hostIds.has(host)),
  );

  return {
    ...payload,
    events: selected.map(({ event }) => event),
    known_hosts: knownHosts,
    asset_criticality_map: assetCriticalityMap,
  };
}

/** Format FastAPI plain-text and Pydantic validation responses for the status area. */
function formatApiError(status, responseBody) {
  let detail = responseBody;
  try {
    const parsed = JSON.parse(responseBody);
    if (Array.isArray(parsed.detail)) {
      detail = parsed.detail.map((item) => {
        const location = Array.isArray(item.loc) ? item.loc.join(".") : "";
        const message = item.msg || JSON.stringify(item);
        return location ? `${location}: ${message}` : message;
      }).join("; ");
    } else if (typeof parsed.detail === "string") {
      detail = parsed.detail;
    } else if (parsed.detail !== undefined) {
      detail = JSON.stringify(parsed.detail);
    } else {
      detail = JSON.stringify(parsed);
    }
  } catch {
    // Keep non-JSON response text as-is.
  }

  const message = typeof detail === "string" ? detail.trim() : String(detail);
  return message ? `API error (${status}): ${message}` : `API error (${status})`;
}

/** Sorts risk scores in descending order. The API already sorts them,
 * but this also keeps the dashboard internally consistent. */
function sortRiskScoresDescending(riskScores) {
  return [...riskScores].sort((a, b) => b.score - a.score);
}

/** Returns a valid non-negative minimum score, defaulting invalid input to 0. */
function normalizeMinimumScore(value) {
  const minimum = typeof value === "number" ? value : Number(value);
  return Number.isFinite(minimum) && minimum >= 0 ? minimum : 0;
}

/** Sorts scores descending and retains positive scores at or above the minimum. */
function filterRiskScores(riskScores, minimumScore = 0) {
  const minimum = normalizeMinimumScore(minimumScore);
  return sortRiskScoresDescending(riskScores).filter(
    (riskScore) => riskScore.score > 0 && riskScore.score >= minimum,
  );
}

/** Returns a clamped page of an already sorted score list. */
function paginateRiskScores(sortedScores, requestedPage, pageSize = 10) {
  const safePageSize = Number.isInteger(pageSize) && pageSize > 0 ? pageSize : 10;
  const totalItems = sortedScores.length;
  const totalPages = Math.ceil(totalItems / safePageSize);
  if (totalPages === 0) {
    return { items: [], page: 0, pageSize: safePageSize, totalItems, totalPages };
  }

  const numericPage = Number(requestedPage);
  const page = Number.isFinite(numericPage)
    ? Math.min(totalPages, Math.max(1, Math.floor(numericPage)))
    : 1;
  const start = (page - 1) * safePageSize;
  return {
    items: sortedScores.slice(start, start + safePageSize),
    page,
    pageSize: safePageSize,
    totalItems,
    totalPages,
  };
}

// Allows testing under Node.js (this block is skipped in the browser,
// where `module` is undefined).
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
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
  };
}

// --- 2. DOM/fetch code (runs in the browser only) --------------------------

if (typeof window !== "undefined") {
  const DEMO_EVENTS = buildDemoEvents();

  document.getElementById("load-demo-btn").addEventListener("click", runDemoScenario);
  document.getElementById("load-lanl-btn").addEventListener("click", runLanlScenario);
  const minimumScoreInput = document.getElementById("minimum-score");
  const previousPageButton = document.getElementById("risk-page-previous");
  const nextPageButton = document.getElementById("risk-page-next");
  const pageStatus = document.getElementById("risk-page-status");
  const graphShowMoreButton = document.getElementById("graph-show-more");
  const graphShowAllButton = document.getElementById("graph-show-all");
  const graphShowTopButton = document.getElementById("graph-show-top7");
  const graphDestinationStatus = document.getElementById("graph-destination-status");
  const PAGE_SIZE = 10;
  let currentReport = null;
  let filteredRiskScores = [];
  let currentPage = 1;
  let graphDisplayController = null;
  let graphNetwork = null;
  minimumScoreInput.addEventListener("input", () => {
    if (currentReport) {
      currentPage = 1;
      prepareRiskTable(currentReport);
    }
  });
  previousPageButton.addEventListener("click", () => changeRiskPage(currentPage - 1));
  nextPageButton.addEventListener("click", () => changeRiskPage(currentPage + 1));
  graphShowMoreButton.addEventListener("click", () => changeGraphDisplay("showMore"));
  graphShowAllButton.addEventListener("click", () => changeGraphDisplay("showAll"));
  graphShowTopButton.addEventListener("click", () => changeGraphDisplay("showTop7"));

  async function runDemoScenario() {
    setStatus("Running pipeline...", "loading");
    document.getElementById("load-demo-btn").disabled = true;

    const requestBody = {
      events: DEMO_EVENTS,
      known_hosts: ["10.0.0.50", "10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.40"],
      start_node: "10.0.0.50",
      feature_window_start: "2026-08-05T00:00:00Z",
      feature_window_end: "2026-08-06T00:00:00Z",
      baseline_window_start: "2026-07-23T00:00:00Z",
      baseline_window_end: "2026-08-06T00:00:00Z",
      asset_criticality_map: { "10.0.0.10": 0.9, "10.0.0.20": 0.95, "10.0.0.30": 0.3, "10.0.0.40": 0.2 },
    };

    try {
      const response = await fetch("/api/v1/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
      });
      if (!response.ok) {
        const detail = await response.text();
        throw new Error(formatApiError(response.status, detail));
      }
      const report = await response.json();
      renderReport(report);
      setStatus(`Complete — ${report.risk_scores.length} risk scores, ${report.recommendations.length} recommendations.`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    } finally {
      document.getElementById("load-demo-btn").disabled = false;
    }
  }

  async function runLanlScenario() {
    setStatus("Loading real LANL data...", "loading");
    document.getElementById("load-lanl-btn").disabled = true;
    try {
      const payloadResponse = await fetch("/dashboard/lanl_demo_payload.json");
      const fullPayload = await payloadResponse.json();
      const requestBody = selectLanlPayloadSubset(fullPayload);

      setStatus("Running pipeline (real data)...", "loading");
      const response = await fetch("/api/v1/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody),
      });
      if (!response.ok) {
        const detail = await response.text();
        throw new Error(formatApiError(response.status, detail));
      }
      const report = await response.json();
      renderReport(report);
      setStatus(`Complete (real LANL data) — ${report.risk_scores.length} risk scores.`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    } finally {
      document.getElementById("load-lanl-btn").disabled = false;
    }
  }

  function setStatus(text, state) {
    const el = document.getElementById("status-text");
    el.textContent = text;
    el.className = state ? `status-${state}` : "";
  }

  function renderReport(report) {
    currentReport = report;
    currentPage = 1;
    graphDisplayController = createGraphDisplayController(report);
    document.getElementById("results").hidden = false;
    prepareRiskTable(report);
    renderRecommendations(report);
    renderGraph(graphDisplayController.getView());
  }

  function prepareRiskTable(report) {
    const minimumScore = normalizeMinimumScore(minimumScoreInput.value);
    if (minimumScoreInput.value !== String(minimumScore)) {
      minimumScoreInput.value = String(minimumScore);
    }
    filteredRiskScores = filterRiskScores(report.risk_scores, minimumScore);
    renderRiskPage(minimumScore);
  }

  function changeRiskPage(requestedPage) {
    const page = paginateRiskScores(filteredRiskScores, requestedPage, PAGE_SIZE).page;
    if (page === currentPage) return;
    currentPage = page;
    renderRiskPage(normalizeMinimumScore(minimumScoreInput.value));
  }

  function renderRiskPage(minimumScore) {
    const tbody = document.getElementById("risk-table-body");
    const page = paginateRiskScores(filteredRiskScores, currentPage, PAGE_SIZE);
    currentPage = page.page;
    const fragment = document.createDocumentFragment();

    const caption = document.getElementById("risk-table-caption");
    if (caption) {
      const firstResult = page.totalItems ? (page.page - 1) * PAGE_SIZE + 1 : 0;
      const lastResult = Math.min(page.page * PAGE_SIZE, page.totalItems);
      const range = page.totalItems ? `${firstResult}–${lastResult}` : "0";
      caption.textContent = `Showing ${range} of ${page.totalItems} results (minimum score: ${minimumScore})`;
    }

    page.items.forEach((rs, i) => {
      const row = document.createElement("tr");
      row.style.setProperty("--row-index", i);

      const tdTarget = document.createElement("td");
      tdTarget.textContent = rs.target_node;
      row.appendChild(tdTarget);

      const tdTechnique = document.createElement("td");
      tdTechnique.className = "technique-id";
      tdTechnique.textContent = rs.technique_id;
      row.appendChild(tdTechnique);

      const tdProbability = document.createElement("td");
      tdProbability.textContent = formatProbability(rs.probability);
      row.appendChild(tdProbability);

      const tdCriticality = document.createElement("td");
      tdCriticality.textContent = rs.asset_criticality.toFixed(2);
      row.appendChild(tdCriticality);

      const tdSeverity = document.createElement("td");
      tdSeverity.textContent = rs.technique_severity.toFixed(2);
      row.appendChild(tdSeverity);

      const tdScore = document.createElement("td");
      tdScore.style.color = riskColor(rs.score);
      tdScore.style.fontWeight = "600";
      tdScore.textContent = formatRiskScore(rs.score);
      row.appendChild(tdScore);

      const tdConfidence = document.createElement("td");
      tdConfidence.textContent = formatConfidence(rs.baseline_confidence);
      row.appendChild(tdConfidence);

      fragment.appendChild(row);
    });
    tbody.replaceChildren(fragment);
    pageStatus.textContent = `Page ${page.page} of ${page.totalPages}`;
    previousPageButton.disabled = page.page <= 1;
    nextPageButton.disabled = page.page === 0 || page.page >= page.totalPages;
  }

  function renderRecommendations(report) {
    const list = document.getElementById("recommendations-list");
    list.innerHTML = "";
    for (const rec of report.recommendations) {
      const li = document.createElement("li");

      const mitigationSpan = document.createElement("span");
      mitigationSpan.className = "mitigation-id";
      mitigationSpan.textContent = `[${rec.mitigation_id || "N/A"}]`;
      li.appendChild(mitigationSpan);
      li.appendChild(document.createTextNode(` ${rec.action}`));

      const rationaleDiv = document.createElement("div");
      rationaleDiv.className = "rationale";
      rationaleDiv.textContent = rec.rationale;
      li.appendChild(rationaleDiv);

      list.appendChild(li);
    }
  }

  function renderGraph(view) {
    const container = document.getElementById("graph-container");
    const { graphData } = view;
    const { nodes, edges } = graphData;
    graphDestinationStatus.textContent =
      `Showing ${view.displayedDestinations} of ${view.totalDestinations} predicted destinations`;
    graphShowMoreButton.disabled = view.displayedDestinations >= view.totalDestinations;
    graphShowAllButton.disabled = view.displayedDestinations >= view.totalDestinations;
    graphShowTopButton.disabled = view.displayedDestinations <= 7;

    const graphHeight = view.displayedDestinations <= 7
      ? 420
      : 220 + view.displayedDestinations * 54;
    container.style.height = `${graphHeight}px`;
    const data = { nodes: new vis.DataSet(nodes), edges: new vis.DataSet(edges) };
    // Use a deterministic, fast hierarchical layout that matches the graph's
    // existing star/tree structure. A physics-based layout is O(n²) and was
    // found to freeze the browser with hundreds of nodes during real LANL testing.
    const options = {
      nodes: {
        shape: "dot",
        size: 24,
        borderWidth: 3,
        borderWidthSelected: 4,
        font: { color: "#ffffff", size: 15, face: "Segoe UI, sans-serif", strokeWidth: 3, strokeColor: "#0d0f16" },
        shadow: { enabled: true, color: "rgba(0,0,0,0.45)", size: 10, x: 2, y: 3 },
      },
      edges: {
        font: {
          color: "#ffffff",
          size: 11,
          face: "Segoe UI, sans-serif",
          strokeWidth: 4,
          strokeColor: "#0d0f16",
          align: "top",
          background: "rgba(13, 15, 22, 0.9)",
        },
        arrows: { to: { enabled: true, scaleFactor: 0.65 } },
        smooth: false,
        shadow: false,
      },
      layout: {
        hierarchical: {
          direction: "LR",
          sortMethod: "directed",
          levelSeparation: 220,
          nodeSpacing: view.displayedDestinations <= 7
            ? 140
            : Math.max(48, (graphHeight - 120) / view.displayedDestinations),
        },
      },
      physics: false,
      autoResize: true,
    };
    if (graphNetwork) graphNetwork.destroy();
    graphNetwork = new vis.Network(container, data, options);
    graphNetwork.fit({ animation: false });
  }

  function changeGraphDisplay(action) {
    if (!currentReport || !graphDisplayController) return;
    renderGraph(graphDisplayController[action]());
  }

  function buildDemoEvents() {
    // Keep the scenario consistent with scripts/demo_end_to_end.py.
    return [
      { event_id: "net-1", timestamp: "2026-08-05T02:15:00Z", source: "network", source_host: "10.0.0.50", target_host: "10.0.0.10", raw_action: "tcp_connect:rdp", mitre_technique_id: "T1021.001", metadata: { dst_port: "3389", protocol: "tcp" } },
      { event_id: "net-2", timestamp: "2026-08-05T02:20:00Z", source: "network", source_host: "10.0.0.10", target_host: "10.0.0.20", raw_action: "tcp_connect:smb_admin_shares", mitre_technique_id: "T1021.002", metadata: { dst_port: "445", protocol: "tcp" } },
      { event_id: "net-3", timestamp: "2026-08-05T10:00:00Z", source: "network", source_host: "10.0.0.40", target_host: "10.0.0.30", raw_action: "tcp_connect:port_8080", metadata: { dst_port: "8080", protocol: "tcp" } },
      { event_id: "net-4", timestamp: "2026-08-05T10:00:00Z", source: "network", source_host: "10.0.0.40", target_host: "10.0.0.10", raw_action: "tcp_connect:port_5432", metadata: { dst_port: "5432", protocol: "tcp" } },
      { event_id: "auth-1", timestamp: "2026-08-05T02:16:00Z", source: "auth", source_host: "10.0.0.50", target_host: "10.0.0.10", user: "svc_admin", raw_action: "auth_attempt", mitre_technique_id: "T1078", metadata: { outcome: "success" } },
      { event_id: "auth-2", timestamp: "2026-08-05T02:17:00Z", source: "auth", source_host: "10.0.0.50", target_host: "10.0.0.20", user: "svc_admin", raw_action: "auth_attempt", metadata: { outcome: "failure" } },
      { event_id: "auth-3", timestamp: "2026-08-05T02:21:00Z", source: "auth", source_host: "10.0.0.10", target_host: "10.0.0.20", user: "svc_admin", raw_action: "auth_attempt", mitre_technique_id: "T1078", metadata: { outcome: "success" } },
      { event_id: "auth-4", timestamp: "2026-08-05T10:00:00Z", source: "auth", source_host: "10.0.0.40", target_host: "10.0.0.10", user: "alice", raw_action: "auth_attempt", mitre_technique_id: "T1078", metadata: { outcome: "success" } },
    ];
  }
}
