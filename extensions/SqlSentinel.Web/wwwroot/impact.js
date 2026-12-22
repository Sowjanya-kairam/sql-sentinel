"use strict";

const impactForm = document.querySelector("#validate-form");
const procedure = document.querySelector("#procedure");
const modifiedSql = document.querySelector("#modified-sql");
const validate = document.querySelector("#validate");
const cancelImpact = document.querySelector("#cancel-impact");
const impactProgress = document.querySelector("#impact-progress");
const impactStatus = document.querySelector("#impact-status");
const impactResults = document.querySelector("#impact-results");
let request;

function originalDefinition() {
    for (const definition of document.querySelectorAll("[data-original]")) {
        definition.hidden = definition.dataset.original !== procedure.value;
    }
}

function node(tag, text) {
    const element = document.createElement(tag);
    if (text) {
        element.textContent = text;
    }
    return element;
}

function locationLabel(evidence) {
    const range = evidence.location;
    return `${evidence.origin} · ${evidence.path}:${range.line}:${range.column}–${range.endLine}:${range.endColumn}`;
}

function detail(evidence) {
    const item = node("li", locationLabel(evidence));
    if (evidence.excerpt) {
        const source = node("pre");
        source.className = "source";
        source.append(node("code", evidence.excerpt));
        item.append(source);
    }
    return item;
}

function evidenceList(evidence) {
    const list = node("ul");
    list.className = "impact-evidence";
    for (const source of evidence) {
        list.append(detail(source));
    }
    return list;
}

function words(code) {
    return code.replaceAll("-", " ");
}

function displayResult(result) {
    const coverage = document.querySelector("#coverage");
    coverage.textContent = result.message;

    const sites = document.querySelector("#affected-sites");
    sites.replaceChildren();
    for (const site of result.sites) {
        const item = node("li");
        item.append(node("code", site.method), node("p", `${site.api} · ${locationLabel(site.location)}`));
        sites.append(item);
    }
    if (result.sites.length === 0) {
        sites.append(node("li", "No affected execution site is shown."));
    }

    const findings = document.querySelector("#findings");
    findings.replaceChildren();
    for (const finding of result.findings) {
        const row = node("tr");
        const rule = node("td", finding.rule);
        rule.append(node("p", finding.member ?? finding.kind));
        const location = node("td");
        location.append(node("code", finding.method), node("p", locationLabel(finding.occurrence)));
        const reason = node("td", words(finding.explanation));
        if (finding.severity) {
            reason.append(node("p", finding.severity));
        }
        if (finding.evidence.length) {
            const evidence = node("details");
            evidence.append(node("summary", "Source evidence"), evidenceList(finding.evidence));
            reason.append(evidence);
        }
        const certainty = node("td", finding.certainty);
        certainty.dataset.certainty = finding.certainty;
        row.append(rule, location, certainty, node("td", finding.attribution), reason);
        findings.append(row);
    }
    document.querySelector("#findings-table").hidden = result.findings.length === 0;
    document.querySelector("#no-findings").hidden = result.findings.length > 0;

    const gapList = document.querySelector("#gaps");
    gapList.replaceChildren();
    for (const gap of result.gaps) {
        const item = node("li");
        item.append(node("strong", `${gap.scope} · ${words(gap.reason)}`), node("p", gap.missingEvidence));
        if (gap.evidence) {
            item.append(evidenceList([gap.evidence]));
        }
        gapList.append(item);
    }
    document.querySelector("#coverage-gaps").hidden = result.gaps.length === 0;

    const baseline = document.querySelector("#baseline-results");
    baseline.replaceChildren();
    for (const check of result.baselineChecks) {
        const attribution = check.attribution === "Not applicable" ? "" : ` · ${check.attribution}`;
        baseline.append(node("li", `${check.method} · ${check.member ?? check.kind} · ${check.certainty}${attribution}`));
    }
    document.querySelector("#baseline-checks").hidden = result.baselineChecks.length === 0;
    document.querySelector("#original-digest").textContent = result.originalSha256;
    document.querySelector("#upload-digest").textContent = result.uploadSha256;
    document.querySelector("#facts-digest").textContent = result.factsSha256;
    impactResults.hidden = false;
}

procedure.addEventListener("change", () => {
    originalDefinition();
    modifiedSql.value = "";
    impactResults.hidden = true;
    impactStatus.textContent = "Select the modified definition for this procedure.";
    delete impactStatus.dataset.state;
});
originalDefinition();

cancelImpact.addEventListener("click", () => request?.abort());

impactForm.addEventListener("submit", async event => {
    event.preventDefault();
    if (request) {
        return;
    }
    const fields = new FormData(impactForm);
    const uploaded = modifiedSql.files[0];
    impactResults.hidden = true;
    if (!uploaded || uploaded.size === 0 || uploaded.size > 64 * 1024) {
        impactStatus.textContent = "Choose one nonempty SQL file up to 64 KiB.";
        impactStatus.dataset.state = "invalid";
        return;
    }

    request = new AbortController();
    validate.disabled = procedure.disabled = modifiedSql.disabled = true;
    cancelImpact.hidden = impactProgress.hidden = false;
    impactStatus.textContent = "Validating the uploaded definition against the pinned C# sites…";
    impactStatus.dataset.state = "running";
    try {
        const response = await fetch(impactForm.action, { method: "POST", body: fields, signal: request.signal });
        const result = response.headers.get("content-type")?.includes("application/json") ? await response.json() : null;
        if (!response.ok) {
            impactStatus.textContent = result?.message ?? "Validation could not start. Refresh the page and try again.";
            impactStatus.dataset.state = "failed";
            return;
        }
        displayResult(result);
        impactStatus.textContent = result.state === "invalid" ? result.message : `Validation finished for ${result.procedure}.`;
        impactStatus.dataset.state = result.state;
    } catch (error) {
        impactStatus.dataset.state = error.name === "AbortError" ? "cancelled" : "failed";
        impactStatus.textContent = error.name === "AbortError"
            ? "Validation cancelled. Select a file to try again."
            : "Validation could not return a result. Try again.";
    } finally {
        request = null;
        validate.disabled = procedure.disabled = modifiedSql.disabled = false;
        cancelImpact.hidden = impactProgress.hidden = true;
    }
});
