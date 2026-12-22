import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import http from "node:http";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const [browser, prepared, mode] = process.argv.slice(2);
assert.ok(browser && prepared, "Usage: node verify-preview.mjs CHROMIUM_EXECUTABLE PREPARED_DIRECTORY");
const origin = "http://127.0.0.1:5181";
const scratch = await mkdtemp("/tmp/sql-sentinel-web-browser.");
const chrome = spawn(browser, ["--headless", "--no-sandbox", "--disable-gpu", "--disable-background-networking",
    "--remote-debugging-pipe", `--user-data-dir=${scratch}`, "about:blank"],
{ stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });

let id = 0;
let incoming = "";
const pending = new Map();
chrome.stdio[4].setEncoding("utf8");
chrome.stdio[4].on("data", data => {
    incoming += data;
    const messages = incoming.split("\0");
    incoming = messages.pop();
    for (const raw of messages) {
        const packet = JSON.parse(raw);
        const complete = pending.get(packet.id);
        if (!complete) {
            continue;
        }
        pending.delete(packet.id);
        complete(packet);
    }
});
chrome.on("error", error => console.error(error.message));

function cdp(method, params = {}, sessionId) {
    return new Promise((resolve, reject) => {
        const request = ++id;
        const timer = setTimeout(() => {
            pending.delete(request);
            reject(new Error(`Browser timeout: ${method}`));
        }, 10_000);
        pending.set(request, packet => {
            clearTimeout(timer);
            if (packet.error) {
                reject(new Error(packet.error.message));
            } else {
                resolve(packet.result);
            }
        });
        chrome.stdio[3].write(JSON.stringify({ id: request, method, params, sessionId }) + "\0");
    });
}

async function until(check, label, milliseconds = 120_000) {
    const end = Date.now() + milliseconds;
    while (Date.now() < end) {
        const value = await check();
        if (value) {
            return value;
        }
        await sleep(250);
    }
    throw new Error(`Timed out: ${label}`);
}

async function request(handler, options) {
    return fetch(`${origin}/?handler=${handler}`, { redirect: "manual", ...options });
}

async function post(handler, body, cookie) {
    return request(handler, {
        method: "POST",
        body: new URLSearchParams(body),
        headers: cookie ? { Cookie: cookie } : undefined
    });
}

const state = async () => (await request("Status")).json();
const tempDirs = async prefix => (await readdir("/tmp")).filter(name => name.startsWith(prefix)).sort();
const reportUrl = (run, format) => `Report&id=${run.id}&format=${format}`;

async function verifyEvidenceLinks(tab) {
    const child = await until(async () => (await tab("Page.getFrameTree")).frameTree.childFrames?.find(frame =>
        frame.frame.url.includes("format=view")), "rendered report frame");
    const { executionContextId: contextId } = await tab("Page.createIsolatedWorld", {
        frameId: child.frame.id,
        worldName: "sql-sentinel-verification"
    });
    async function evaluate(expression) {
        const result = await tab("Runtime.evaluate", { expression, contextId, returnByValue: true });
        assert.equal(result.exceptionDetails, undefined);
        return result.result.value;
    }

    await until(() => evaluate("!!document.querySelector('#matrix')"), "report matrix rendered");
    for (const prefix of ["C# ", "SQL "]) {
        const target = await evaluate(`(() => {
            const link = [...document.querySelectorAll('a[href^="#"]')].find(
                candidate => candidate.textContent.startsWith(${JSON.stringify(prefix)}));
            if (!link) return null;
            const anchor = document.getElementById(link.hash.slice(1));
            if (!anchor?.textContent.trim()) return null;
            link.click();
            return link.hash;
        })()`);
        assert.ok(target, `Missing rendered ${prefix.trim()} evidence link`);
        await until(async () => await evaluate("location.hash") === target, `${prefix.trim()} evidence navigation`);
    }

    console.log("PASS sandboxed Chromium report rendered and followed C# and SQL evidence anchors");
}

async function openPreview() {
    const { targetId } = await cdp("Target.createTarget", { url: "about:blank" });
    const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
    const tab = (method, params) => cdp(method, params, sessionId);
    await tab("Page.navigate", { url: origin });
    return tab;
}

try {
    if (mode === "--report") {
        await verifyEvidenceLinks(await openPreview());
    } else if (mode === "--cancel") {
        await verifyCancellation(await openPreview());
    } else if (mode === "--failed") {
        const tab = await openPreview();
        await until(async () => (await tab("Runtime.evaluate", {
            expression: `document.querySelector("#status")?.dataset.state === "failed" &&
                document.querySelector("#report").hidden && !document.querySelector("#analyze").disabled`,
            returnByValue: true
        })).result.value, "visible failure and retry");
        console.log("PASS Chromium displays a recoverable failure and hides report actions");
    } else {
        await verifyPreview();
    }
} finally {
    const exited = new Promise(resolve => chrome.once("exit", resolve));
    try {
        await cdp("Browser.close");
    } finally {
        chrome.kill();
        await Promise.race([exited, sleep(3000)]);
        await rm(scratch, { recursive: true, force: true });
    }
}

async function verifyPreview() {
    const badHost = await new Promise((resolve, reject) => {
        http.get(origin, { headers: { Host: "outside.invalid" } }, response => {
            response.resume();
            resolve(response.statusCode);
        }).on("error", reject);
    });
    assert.equal(badHost, 400);
    assert.equal((await post("Analyze", { profile: "consolidated" })).status, 400);
    assert.equal((await post("Cancel", { id: "00000000-0000-0000-0000-000000000001" })).status, 400);
    assert.equal((await request("Analyze", {
        method: "POST",
        body: new FormData()
    })).status, 415);
    const page = await fetch(origin);
    const cookie = page.headers.get("set-cookie").split(";")[0];
    const token = (await page.text()).match(/name="__RequestVerificationToken"[^>]*value="([^"]+)"/)[1];
    const csrf = { __RequestVerificationToken: token };
    for (const invalid of [
        { profile: "../../tmp" },
        { profile: "https://example.invalid/project.git" },
        { profile: "Consolidated" },
        { profile: "consolidated", path: "/tmp" },
        { profile: "consolidated", command: "git status" }
    ]) {
        assert.equal((await post("Analyze", { ...csrf, ...invalid }, cookie)).status, 400);
    }
    assert.equal((await request("Report&id=00000000-0000-0000-0000-000000000001&format=html")).status, 404);
    assert.equal((await state()).state, "ready");
    console.log("PASS HTTP host filtering, both antiforgery gates, rejected uploads/inputs, stale report rejection");

    const tab = await openPreview();
    async function js(expression) {
        const result = await tab("Runtime.evaluate", { expression, returnByValue: true });
        if (result.exceptionDetails) {
            throw new Error(`Browser evaluation failed: ${expression}`);
        }
        return result.result.value;
    }
    await until(() => js("!!document.querySelector('#analyze') && !!document.querySelector('#status').dataset.state"), "preview loaded");
    await tab("Emulation.setDeviceMetricsOverride", { width: 390, height: 820, deviceScaleFactor: 1, mobile: true });
    assert.equal(await js("document.documentElement.scrollWidth === innerWidth"), true);
    assert.equal(await js("getComputedStyle(document.querySelector('.revision-grid')).gridTemplateColumns.split(' ').length"), 1);
    await tab("Emulation.clearDeviceMetricsOverride");
    assert.equal(await js("getComputedStyle(document.querySelector('.revision-grid')).gridTemplateColumns.split(' ').length"), 2);
    await tab("Input.dispatchKeyEvent", { type: "rawKeyDown", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
    await tab("Input.dispatchKeyEvent", { type: "keyUp", key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
    assert.equal(await js("document.activeElement.id"), "profile");
    console.log("PASS Chromium mobile and desktop layout, keyboard focus");

    async function submit(profile) {
        await until(() => js("!!document.querySelector('#analyze') && !document.querySelector('#analyze').disabled"), "Analyze available");
        await js(`(() => {
            const select = document.querySelector("#profile");
            select.value = ${JSON.stringify(profile)};
            select.dispatchEvent(new Event("change"));
            return true;
        })()`);
        assert.equal(await js("document.querySelector('.revision-set:not([hidden])').dataset.profile"), profile);
        const pins = profile === "r01" ? ["e86de3332afc", "9da8a18bede7"] : ["4c0856dc0f3f", "d36608e169ba"];
        for (const pin of pins) {
            assert.ok((await js("document.querySelector('.revision-set:not([hidden])').textContent")).includes(pin));
        }
        await js("document.querySelector('#analyze').click()");
        return until(async () => {
            const job = await state();
            return job.state === "running" ? job : null;
        }, `${profile} started`);
    }

    const downloads = await mkdtemp(join(scratch, "downloads."));
    await cdp("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: downloads });
    let prior;
    for (const profile of ["consolidated", "consolidated", "r01", "r01"]) {
        const started = await submit(profile);
        if (prior) {
            assert.equal((await request(reportUrl(prior, "html"))).status, 404);
        }
        assert.equal((await post("Analyze", { ...csrf, profile }, cookie)).status, 409);
        assert.equal((await request(reportUrl(started, "view"))).status, 404);
        const terminal = await until(async () => {
            const job = await state();
            return job.id === started.id && job.state !== "running" ? job : null;
        }, `${profile} completed`);
        assert.equal(terminal.state, "completed");
        assert.ok(terminal.elapsedSeconds > 0);
        await until(() => js("!document.querySelector('#report').hidden && !!document.querySelector('#report-frame').getAttribute('src')"), "report linked");
        const frameTree = await tab("Page.getFrameTree");
        assert.ok(frameTree.frameTree.childFrames?.some(frame =>
            frame.frame.url.includes("format=view") && frame.frame.securityOrigin === "://") ||
            await js("document.querySelector('#report-frame').sandbox.length === 0 && !!document.querySelector('#report-frame').src"));
        const view = await request(reportUrl(terminal, "view"));
        assert.match(view.headers.get("content-security-policy"), /frame-ancestors 'self'; sandbox/);
        assert.equal(view.headers.get("cache-control"), "no-store");
        const html = await readFile(join(prepared, "rc1", "demo", `${profile}.html`));
        assert.deepEqual(Buffer.from(await view.arrayBuffer()), html);
        for (const format of ["html", "json"]) {
            const response = await request(reportUrl(terminal, format));
            const filename = `sql-sentinel-report.${format}`;
            assert.match(response.headers.get("content-disposition"), /^attachment;/);
            const expected = await readFile(join(prepared, "rc1", "demo", `${profile}.${format}`));
            assert.deepEqual(Buffer.from(await response.arrayBuffer()), expected);
            await rm(join(downloads, filename), { force: true });
            await js(`document.querySelector('#${format}-download').click()`);
            await until(async () => {
                try {
                    assert.deepEqual(await readFile(join(downloads, filename)), expected);
                    return true;
                } catch (error) {
                    if (error.code === "ENOENT") {
                        return false;
                    }
                    throw error;
                }
            }, `${format} browser download`);
        }
        console.log(`PASS ${profile} browser run, inline report and both browser downloads match RC1 bytes (${terminal.elapsedSeconds}s)`);
        prior = terminal;
    }

    await verifyEvidenceLinks(tab);

    await verifyCancellation(tab);
}

async function verifyCancellation(tab) {
    async function js(expression) {
        const result = await tab("Runtime.evaluate", { expression, returnByValue: true });
        assert.equal(result.exceptionDetails, undefined);
        return result.result.value;
    }

    const scratchPrefixes = ["sql-sentinel-web-run.", "sql-sentinel-input-", "sql-sentinel-bind-"];
    const before = await Promise.all(scratchPrefixes.map(tempDirs));
    await until(() => js("!!document.querySelector('#analyze') && !document.querySelector('#analyze').disabled"), "Analyze available");
    await js(`(() => {
        const select = document.querySelector("#profile");
        select.value = "consolidated";
        select.dispatchEvent(new Event("change"));
        document.querySelector("#analyze").click();
    })()`);
    const cancelled = await until(async () => {
        const job = await state();
        return job.state === "running" ? job : null;
    }, "cancellable run started");
    await until(async () => (await tempDirs("sql-sentinel-bind-")).length > before[2].length, "active binding worker");
    await until(() => js("!document.querySelector('#cancel-form').hidden && !document.querySelector('#progress').hidden"), "Cancel and progress available");
    await js("document.querySelector('#cancel-form button').click()");
    await until(async () => (await state()).state === "cancelled", "cancelled");
    assert.equal((await request(reportUrl(cancelled, "view"))).status, 404);
    assert.deepEqual(await Promise.all(scratchPrefixes.map(tempDirs)), before);
    await until(() => js("document.querySelector('#report').hidden && !document.querySelector('#analyze').disabled"), "retry available");
    console.log("PASS browser cancellation during binding, no exports, scratch cleanup and retry");
}
