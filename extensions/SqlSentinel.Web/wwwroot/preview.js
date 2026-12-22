"use strict";

const profile = document.querySelector("#profile");
const analyze = document.querySelector("#analyze");
const cancelForm = document.querySelector("#cancel-form");
const status = document.querySelector("#status");
const elapsed = document.querySelector("#elapsed");
const progress = document.querySelector("#progress");
const report = document.querySelector("#report");
const frame = document.querySelector("#report-frame");

const savedProfile = window.sessionStorage.getItem("sql-sentinel-reference-profile");
if ([...profile.options].some(option => option.value === savedProfile)) {
    profile.value = savedProfile;
}
profile.addEventListener("change", () => {
    window.sessionStorage.setItem("sql-sentinel-reference-profile", profile.value);
    showRevisions();
});
function showRevisions() {
    for (const group of document.querySelectorAll("[data-profile]")) {
        group.hidden = group.dataset.profile !== profile.value;
    }
}
showRevisions();

async function updateStatus() {
    try {
        const response = await fetch("/?handler=Status");
        if (!response.ok) {
            throw new Error("Status unavailable");
        }
        const job = await response.json();
        const active = job.state === "running" || job.state === "cancelling";
        const message = job.profile ? `${job.profile} · ${job.message}` : job.message;
        if (status.textContent !== message) {
            status.textContent = message;
        }
        status.dataset.state = job.state;
        analyze.disabled = active;
        progress.hidden = !active;
        cancelForm.hidden = job.state !== "running";
        document.querySelector("#cancel-id").value = job.id ?? "";
        elapsed.hidden = !job.id;
        elapsed.textContent = `Elapsed ${job.elapsedSeconds}s`;

        const available = job.state === "completed" || job.state === "incomplete";
        report.hidden = !available;
        if (available) {
            const base = `/?handler=Report&id=${encodeURIComponent(job.id)}&format=`;
            if (frame.getAttribute("src") !== base + "view") {
                frame.src = base + "view";
                document.querySelector("#html-download").href = base + "html";
                document.querySelector("#json-download").href = base + "json";
            }
        } else {
            frame.removeAttribute("src");
            document.querySelector("#html-download").removeAttribute("href");
            document.querySelector("#json-download").removeAttribute("href");
        }
    } catch {
        const message = "Analysis status is temporarily unavailable. Reconnecting…";
        if (status.textContent !== message) {
            status.textContent = message;
        }
        status.dataset.state = "failed";
        report.hidden = true;
        analyze.disabled = true;
        cancelForm.hidden = true;
    } finally {
        window.setTimeout(updateStatus, 1000);
    }
}
updateStatus();
