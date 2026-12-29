(() => {
  "use strict";

  const PAGE_SIZE = 100;
  const DATA_URL = "../data/cves.json";
  const SEVERITY_RANK = {
    CRITICAL: 4,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
    UNKNOWN: 0,
  };
  const VALID_SEVERITIES = new Set(["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]);
  const VALID_KINDS = new Set(["all", "binary", "source"]);
  const VALID_SORTS = new Set(["severity-desc", "published-desc", "cve-asc", "pkg-asc"]);

  const el = {
    meta: document.getElementById("cve-meta"),
    sevTotal: document.getElementById("sev-count-total"),
    sevCritical: document.getElementById("sev-count-critical"),
    sevHigh: document.getElementById("sev-count-high"),
    sevMedium: document.getElementById("sev-count-medium"),
    sevLow: document.getElementById("sev-count-low"),
    sevUnknown: document.getElementById("sev-count-unknown"),
    sevButtons: Array.from(document.querySelectorAll("[data-severity]")),
    kindAll: document.getElementById("cve-kind-all"),
    kindBinary: document.getElementById("cve-kind-binary"),
    kindSource: document.getElementById("cve-kind-source"),
    kindButtons: Array.from(document.querySelectorAll("[data-kind]")),
    search: document.getElementById("cve-search"),
    sort: document.getElementById("cve-sort"),
    resultsCount: document.getElementById("cve-results-count"),
    activeFilters: document.getElementById("cve-active-filters"),
    status: document.getElementById("cve-status"),
    table: document.getElementById("cve-table"),
    tbody: document.getElementById("cve-tbody"),
    pagination: document.getElementById("cve-pagination"),
  };

  let dataset = null;
  let allMatches = [];

  const params = new URLSearchParams(window.location.search);
  const initialSev = (params.get("severity") || "ALL").toUpperCase();
  const state = {
    severity: VALID_SEVERITIES.has(initialSev) ? initialSev : "ALL",
    kind: VALID_KINDS.has(params.get("kind")) ? params.get("kind") : "all",
    pkg: (params.get("pkg") || "").trim(),
    q: params.get("q") || "",
    sort: VALID_SORTS.has(params.get("sort")) ? params.get("sort") : "severity-desc",
    page: Math.max(1, parseInt(params.get("page") || "1", 10) || 1),
  };

  function safeHttpUrl(raw) {
    if (typeof raw !== "string") return "";
    const trimmed = raw.trim();
    if (/^https?:\/\//i.test(trimmed)) return trimmed;
    return "";
  }

  function makeEl(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function makeExternalLink(href, label, className) {
    const valid = safeHttpUrl(href);
    if (!valid) return null;
    const a = makeEl("a", className || "", label);
    a.href = valid;
    a.target = "_blank";
    a.rel = "noopener noreferrer";
    return a;
  }

  function formatDateTime(iso) {
    if (!iso) return "unknown";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().replace("T", " ").slice(0, 16) + " UTC";
  }

  function formatShortDate(iso) {
    if (!iso) return "";
    return String(iso).slice(0, 10);
  }

  function formatNumber(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  function truncateText(text, maxLen) {
    if (!text) return "";
    if (text.length <= maxLen) return text;
    return text.slice(0, maxLen - 1).trimEnd() + "…";
  }

  function severityClass(sev) {
    const upper = String(sev || "UNKNOWN").toUpperCase();
    if (upper === "CRITICAL") return "sev-critical";
    if (upper === "HIGH") return "sev-high";
    if (upper === "MEDIUM") return "sev-medium";
    if (upper === "LOW") return "sev-low";
    return "sev-unknown";
  }

  function buildSearchHaystack(m) {
    return [
      m.cve_id || "",
      m.package || "",
      m.version || "",
      m.severity || "",
      m.affected_range || "",
      m.matched_vendor || "",
      m.matched_product || "",
      m.matched_by || "",
      m.summary || "",
    ]
      .join(" ")
      .toLowerCase();
  }

  function syncURL() {
    const next = new URLSearchParams();
    if (state.severity !== "ALL") next.set("severity", state.severity.toLowerCase());
    if (state.kind !== "all") next.set("kind", state.kind);
    if (state.pkg) next.set("pkg", state.pkg);
    if (state.q.trim()) next.set("q", state.q.trim());
    if (state.sort !== "severity-desc") next.set("sort", state.sort);
    if (state.page > 1) next.set("page", String(state.page));
    const qs = next.toString();
    const target = qs ? `${window.location.pathname}?${qs}` : window.location.pathname;
    try {
      window.history.replaceState(null, "", target);
    } catch (_) {}
  }

  function syncControls() {
    el.sevButtons.forEach((btn) => {
      const isSelected = btn.getAttribute("data-severity") === state.severity;
      btn.setAttribute("aria-pressed", String(isSelected));
      btn.classList.toggle("is-active", isSelected);
    });
    el.kindButtons.forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.getAttribute("data-kind") === state.kind));
    });
    if (el.search.value !== state.q) el.search.value = state.q;
    el.sort.value = state.sort;
  }

  function renderMetaAndSummary(data) {
    const summary = data.summary || {};
    const repoUrl = safeHttpUrl(data.repository || "https://github.com/bomtree/bomtree");
    const ref = data.ref || "main";
    const commit = (data.commit || "").trim();
    const shortCommit = commit ? commit.slice(0, 7) : "";

    el.sevTotal.textContent = formatNumber(summary.total);
    el.sevCritical.textContent = formatNumber(summary.critical);
    el.sevHigh.textContent = formatNumber(summary.high);
    el.sevMedium.textContent = formatNumber(summary.medium);
    el.sevLow.textContent = formatNumber(summary.low);
    el.sevUnknown.textContent = formatNumber(summary.unknown);

    const binCount = allMatches.filter((m) => m.kind !== "source").length;
    const srcCount = allMatches.filter((m) => m.kind === "source").length;
    el.kindAll.textContent = formatNumber(allMatches.length);
    el.kindBinary.textContent = formatNumber(binCount);
    el.kindSource.textContent = formatNumber(srcCount);

    el.meta.textContent = "";
    const checkedSpan = makeEl("span");
    checkedSpan.append("Checked ");
    checkedSpan.append(makeEl("strong", "", formatDateTime(data.checked_at)));
    el.meta.append(checkedSpan);

    if (repoUrl) {
      const repoSpan = makeEl("span");
      repoSpan.append("Snapshot ");
      const refLink = makeExternalLink(
        commit ? `${repoUrl}/commit/${commit}` : `${repoUrl}/tree/${ref}`,
        commit ? `${ref}@${shortCommit} ↗` : `${ref} ↗`,
        "text-link"
      );
      if (refLink) repoSpan.append(refLink);
      el.meta.append(repoSpan);
    }

    const pkgSpan = makeEl("span");
    pkgSpan.append("Packages checked ");
    pkgSpan.append(makeEl("strong", "", formatNumber(data.packages_checked)));
    el.meta.append(pkgSpan);

    const scanSpan = makeEl("span");
    scanSpan.append("CVEs scanned ");
    scanSpan.append(makeEl("strong", "", formatNumber(data.cves_scanned)));
    el.meta.append(scanSpan);
  }

  function getFilteredMatches() {
    const query = state.q.trim().toLowerCase();
    const tokens = query ? query.split(/\s+/).filter(Boolean) : [];
    const pkgFilter = state.pkg.toLowerCase();

    const filtered = allMatches.filter((m) => {
      if (state.severity !== "ALL" && m.severity !== state.severity) return false;
      if (state.kind !== "all" && m.kind !== state.kind) return false;
      if (pkgFilter && m.package.toLowerCase() !== pkgFilter) return false;
      if (tokens.length > 0) {
        for (const tok of tokens) {
          if (!m._haystack.includes(tok)) return false;
        }
      }
      return true;
    });

    filtered.sort((a, b) => {
      switch (state.sort) {
        case "published-desc":
          return (
            (b.date_published || "").localeCompare(a.date_published || "") ||
            (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
            a.cve_id.localeCompare(b.cve_id)
          );
        case "cve-asc":
          return (
            a.cve_id.localeCompare(b.cve_id) ||
            a.package.localeCompare(b.package)
          );
        case "pkg-asc":
          return (
            a.package.toLowerCase().localeCompare(b.package.toLowerCase()) ||
            (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
            a.cve_id.localeCompare(b.cve_id)
          );
        case "severity-desc":
        default:
          return (
            (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0) ||
            (b.score || 0) - (a.score || 0) ||
            a.package.localeCompare(b.package) ||
            a.version.localeCompare(b.version) ||
            a.cve_id.localeCompare(b.cve_id)
          );
      }
    });

    return filtered;
  }

  function renderActiveFilters() {
    el.activeFilters.textContent = "";
    const pills = [];

    if (state.severity !== "ALL") {
      pills.push({
        label: `severity: ${state.severity}`,
        onRemove: () => {
          state.severity = "ALL";
          state.page = 1;
          render();
        },
      });
    }
    if (state.pkg) {
      pills.push({
        label: `package: ${state.pkg}`,
        onRemove: () => {
          state.pkg = "";
          state.page = 1;
          render();
        },
      });
    }
    if (state.kind !== "all") {
      pills.push({
        label: `kind: ${state.kind}`,
        onRemove: () => {
          state.kind = "all";
          state.page = 1;
          render();
        },
      });
    }
    if (state.q.trim()) {
      pills.push({
        label: `search: "${state.q.trim()}"`,
        onRemove: () => {
          state.q = "";
          state.page = 1;
          render();
        },
      });
    }

    if (pills.length === 0) return;

    for (const pill of pills) {
      const span = makeEl("span", "filter-pill");
      span.append(pill.label);
      const btn = makeEl("button", "", "×");
      btn.type = "button";
      btn.setAttribute("aria-label", `Remove filter ${pill.label}`);
      btn.addEventListener("click", pill.onRemove);
      span.append(btn);
      el.activeFilters.append(span);
    }

    const resetBtn = makeEl("button", "filter-reset", "Reset filters");
    resetBtn.type = "button";
    resetBtn.addEventListener("click", () => {
      state.severity = "ALL";
      state.kind = "all";
      state.pkg = "";
      state.q = "";
      state.sort = "severity-desc";
      state.page = 1;
      render();
    });
    el.activeFilters.append(resetBtn);
  }

  function renderPagination(totalItems, totalPages, startIdx, endIdx) {
    el.pagination.textContent = "";
    if (totalItems === 0 || totalPages <= 1) {
      el.pagination.hidden = true;
      return;
    }
    el.pagination.hidden = false;

    el.pagination.append(
      makeEl(
        "div",
        "page-info",
        `Showing ${formatNumber(startIdx + 1)}–${formatNumber(endIdx)} of ${formatNumber(totalItems)}`
      )
    );

    const controls = makeEl("div", "page-controls");
    const addPageBtn = (label, targetPage, disabled, current) => {
      const btn = makeEl("button", "page-btn", label);
      btn.type = "button";
      btn.disabled = Boolean(disabled);
      if (current) btn.setAttribute("aria-current", "page");
      btn.addEventListener("click", () => {
        if (targetPage === state.page) return;
        state.page = targetPage;
        render();
        window.scrollTo({ top: 0, behavior: "smooth" });
      });
      controls.append(btn);
    };

    addPageBtn("← Prev", state.page - 1, state.page <= 1, false);

    const pages = new Set([1, totalPages]);
    for (let p = state.page - 1; p <= state.page + 1; p += 1) {
      if (p >= 1 && p <= totalPages) pages.add(p);
    }
    const sortedPages = Array.from(pages).sort((a, b) => a - b);
    let prev = 0;
    for (const p of sortedPages) {
      if (prev && p - prev > 1) {
        controls.append(makeEl("span", "page-ellipsis", "…"));
      }
      addPageBtn(String(p), p, false, p === state.page);
      prev = p;
    }

    addPageBtn("Next →", state.page + 1, state.page >= totalPages, false);
    el.pagination.append(controls);
  }

  function renderRow(m, repoUrl, ref) {
    const tr = document.createElement("tr");

    // Severity
    const tdSev = makeEl("td");
    const sevLabel = (m.severity || "UNKNOWN").toUpperCase();
    tdSev.append(makeEl("span", `sev-badge ${severityClass(sevLabel)}`, sevLabel));
    if (m.score > 0) {
      tdSev.append(makeEl("div", "sev-score", `CVSS ${Number(m.score).toFixed(1)}`));
    }
    tr.append(tdSev);

    // CVE ID
    const tdCVE = makeEl("td");
    const cveUrl = `https://www.cve.org/CVERecord?id=${encodeURIComponent(m.cve_id)}`;
    const cveLink = makeExternalLink(cveUrl, `${m.cve_id} ↗`, "cve-id-link");
    if (cveLink) {
      tdCVE.append(cveLink);
    } else {
      tdCVE.append(makeEl("span", "cve-id-link", m.cve_id));
    }
    const pubDate = formatShortDate(m.date_published);
    if (pubDate) {
      tdCVE.append(makeEl("div", "cve-date", pubDate));
    }
    tr.append(tdCVE);

    // Package
    const tdPkg = makeEl("td", "pkg-name-cell");
    const pkgRow = makeEl("div", "pkg-name-row");
    const pkgLink = makeEl("a", "pkg-name", `${m.package}:${m.version}`);
    pkgLink.href = `../packages/?q=${encodeURIComponent(m.package)}&kind=${encodeURIComponent(m.kind || "all")}`;
    pkgLink.title = `View ${m.package} on the Packages page`;
    pkgRow.append(pkgLink);
    tdPkg.append(pkgRow);

    const metaRow = makeEl("div", "pkg-meta-row");
    if (m.kind === "source") {
      metaRow.append(makeEl("span", "tag-pill tag-kind", "source"));
    }
    if (repoUrl && m.recipe_path) {
      const rLink = makeExternalLink(
        `${repoUrl}/blob/${encodeURIComponent(ref)}/${m.recipe_path}`,
        "recipe ↗",
        "tag-pill"
      );
      if (rLink) metaRow.append(rLink);
    }
    if (metaRow.childNodes.length > 0) tdPkg.append(metaRow);
    tr.append(tdPkg);

    // Affected range
    const tdRange = makeEl("td");
    tdRange.append(makeEl("div", "range-text", m.affected_range || "—"));
    if (m.matched_by) {
      const mRow = makeEl("div", "pkg-meta-row");
      mRow.append(makeEl("span", "tag-pill", `match: ${m.matched_by}`));
      tdRange.append(mRow);
    }
    tr.append(tdRange);

    // Details
    const tdDetails = makeEl("td", "cve-details-cell");
    const fullSummary = (m.summary || "").trim();
    const preview = truncateText(fullSummary, 170) || "No description provided.";
    tdDetails.append(makeEl("div", "cve-summary-preview", preview));

    const hasRefs = Array.isArray(m.references) && m.references.some((u) => Boolean(safeHttpUrl(u)));
    const hasMatchInfo = Boolean(m.matched_vendor || m.matched_product);
    const isTruncated = fullSummary.length > 170;

    if (isTruncated || hasMatchInfo || hasRefs) {
      const details = makeEl("details", "cve-details");
      details.append(makeEl("summary", "", "Advisory details & references"));
      const body = makeEl("div", "cve-details-body");

      if (isTruncated) {
        body.append(makeEl("div", "", fullSummary));
      }

      if (hasMatchInfo) {
        const meta = makeEl("div", "cve-detail-meta");
        if (m.matched_vendor) {
          const vSpan = makeEl("span");
          vSpan.append("Vendor: ");
          vSpan.append(makeEl("strong", "", m.matched_vendor));
          meta.append(vSpan);
        }
        if (m.matched_product) {
          const pSpan = makeEl("span");
          pSpan.append("Product: ");
          pSpan.append(makeEl("strong", "", m.matched_product));
          meta.append(pSpan);
        }
        body.append(meta);
      }

      if (hasRefs) {
        const ul = makeEl("ul", "cve-refs");
        for (const refUrl of m.references) {
          const valid = safeHttpUrl(refUrl);
          if (!valid) continue;
          const li = document.createElement("li");
          const a = makeExternalLink(valid, valid);
          if (a) {
            li.append(a);
            ul.append(li);
          }
        }
        if (ul.childNodes.length > 0) body.append(ul);
      }

      details.append(body);
      tdDetails.append(details);
    }

    tr.append(tdDetails);
    return tr;
  }

  function render() {
    if (!dataset) return;
    syncControls();
    renderActiveFilters();

    const filtered = getFilteredMatches();
    const totalItems = filtered.length;
    const totalPages = Math.max(1, Math.ceil(totalItems / PAGE_SIZE));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;

    syncURL();

    const startIdx = (state.page - 1) * PAGE_SIZE;
    const endIdx = Math.min(totalItems, startIdx + PAGE_SIZE);
    const slice = filtered.slice(startIdx, endIdx);

    el.resultsCount.textContent = "";
    el.resultsCount.append("Showing ");
    el.resultsCount.append(makeEl("strong", "", formatNumber(totalItems)));
    el.resultsCount.append(totalItems === 1 ? " open CVE" : " open CVEs");

    el.tbody.textContent = "";
    if (totalItems === 0) {
      el.table.hidden = true;
      el.pagination.hidden = true;
      el.status.hidden = false;
      el.status.textContent = "";

      if (allMatches.length === 0) {
        el.status.className = "status-banner is-success";
        el.status.append(makeEl("strong", "", "No open CVEs found"));
        el.status.append(
          makeEl(
            "span",
            "",
            "All evaluated packages are currently clear of unpatched, non-ignored CVE matches."
          )
        );
      } else {
        el.status.className = "empty-state";
        el.status.append(makeEl("strong", "", "No matching CVEs"));
        el.status.append(
          makeEl(
            "span",
            "",
            "Try clearing your active filters or selecting a different severity card."
          )
        );
      }
      return;
    }

    const repoUrl = safeHttpUrl(dataset.repository || "https://github.com/bomtree/bomtree");
    const ref = dataset.ref || "main";
    const frag = document.createDocumentFragment();
    for (const m of slice) {
      frag.append(renderRow(m, repoUrl, ref));
    }
    el.tbody.append(frag);
    el.status.hidden = true;
    el.table.hidden = false;

    renderPagination(totalItems, totalPages, startIdx, endIdx);
  }

  function showLoadError(message) {
    el.meta.textContent = "Scan data unavailable";
    el.resultsCount.textContent = "Failed to load CVEs";
    el.table.hidden = true;
    el.pagination.hidden = true;
    el.status.hidden = false;
    el.status.className = "status-banner is-error";
    el.status.textContent = "";
    el.status.append(makeEl("strong", "", "Could not load CVE report"));
    el.status.append(makeEl("span", "", message));
    el.status.append(
      makeEl(
        "code",
        "",
        "python3 scripts/generate_data.py --bomtree /path/to/bomtree --repo-dir /path/to/bomtree-repo --out-dir site/data"
      )
    );
  }

  // Event listeners
  el.sevButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const sev = btn.getAttribute("data-severity");
      if (!VALID_SEVERITIES.has(sev)) return;
      state.severity = sev === state.severity && sev !== "ALL" ? "ALL" : sev;
      state.page = 1;
      render();
    });
  });

  el.kindButtons.forEach((btn) => {
    btn.addEventListener("click", () => {
      const nextKind = btn.getAttribute("data-kind");
      if (!VALID_KINDS.has(nextKind) || nextKind === state.kind) return;
      state.kind = nextKind;
      state.page = 1;
      render();
    });
  });

  let searchTimer = null;
  el.search.addEventListener("input", () => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      state.q = el.search.value;
      state.page = 1;
      render();
    }, 100);
  });

  el.sort.addEventListener("change", () => {
    if (VALID_SORTS.has(el.sort.value)) {
      state.sort = el.sort.value;
      state.page = 1;
      render();
    }
  });

  syncControls();

  fetch(DATA_URL, { headers: { Accept: "application/json" } })
    .then((res) => {
      if (!res.ok) throw new Error(`HTTP ${res.status} fetching ${DATA_URL}`);
      return res.json();
    })
    .then((data) => {
      if (!data || !Array.isArray(data.matches)) {
        throw new Error("Invalid cves.json format.");
      }
      dataset = data;
      allMatches = data.matches.map((m) => ({
        ...m,
        severity: String(m.severity || "UNKNOWN").toUpperCase(),
        _haystack: buildSearchHaystack(m),
      }));
      renderMetaAndSummary(data);
      render();
    })
    .catch((err) => {
      showLoadError(
        `${err.message}. For local previews, generate site/data/cves.json first:`
      );
    });
})();
