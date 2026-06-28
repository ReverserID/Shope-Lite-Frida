#!/usr/bin/env node
'use strict';

// Shopee Lite API replayer
// Usage:  python run.py 2>&1 | node replay.js
//         node replay.js --file frida.log
//         node replay.js --replay (interactive after capture)

const readline = require('readline');
const https    = require('https');
const http     = require('http');
const url      = require('url');
const fs       = require('fs');

const R  = '\x1b[0m';
const C  = { green: '\x1b[32m', cyan: '\x1b[36m', yellow: '\x1b[33m',
             red: '\x1b[31m', dim: '\x1b[2m', bold: '\x1b[1m', magenta: '\x1b[35m' };

// ── State ──────────────────────────────────────────────────────────────────────
const requests = [];        // all captured REQ objects
const seen     = new Set(); // deduplicated by method+path (no query) for display

// Auth headers extracted from captured requests (most recent wins)
let authHeaders = {};

function updateAuth(req) {
    const keep = ['cookie', 'authorization', 'sz-token', 'shopee-session', 'x-csrftoken', 'x-sap-ri', 'x-sap-sec'];
    keep.forEach(k => { if (req[k]) authHeaders[k] = req[k]; });
}

// ── HTTP request helper ────────────────────────────────────────────────────────
function doRequest(method, rawUrl, extraHeaders, body) {
    return new Promise((resolve, reject) => {
        const parsed  = new url.URL(rawUrl);
        const isHttps = parsed.protocol === 'https:';
        const lib     = isHttps ? https : http;

        const headers = Object.assign({
            'User-Agent':       'okhttp/4.10.0',
            'Accept-Encoding':  'gzip',
        }, authHeaders, extraHeaders || {});

        const options = {
            hostname: parsed.hostname,
            port:     parsed.port || (isHttps ? 443 : 80),
            path:     parsed.pathname + parsed.search,
            method:   method,
            headers:  headers,
            rejectUnauthorized: false,
        };

        const req = lib.request(options, res => {
            const chunks = [];
            res.on('data', d => chunks.push(d));
            res.on('end', () => {
                const raw = Buffer.concat(chunks);
                resolve({ status: res.statusCode, headers: res.headers, body: raw.toString('utf8') });
            });
        });
        req.on('error', reject);
        if (body) req.write(body);
        req.end();
    });
}

// ── Log a captured REQ line ────────────────────────────────────────────────────
function handleReq(json) {
    let parsed;
    try { parsed = JSON.parse(json); } catch (_) { return; }

    requests.push(parsed);
    updateAuth(parsed);

    const u     = new url.URL(parsed.url);
    const key   = parsed.method + ' ' + u.pathname;
    const isNew = !seen.has(key);
    seen.add(key);

    const idx   = `[${requests.length - 1}]`;
    const color = isNew ? C.cyan : C.dim;
    const star  = isNew ? ' ★' : '';
    console.log(`${color}${idx} ${parsed.method} ${parsed.url}${star}${R}`);
}

// ── Interactive replay REPL ────────────────────────────────────────────────────
function showList() {
    console.log(`\n${C.bold}─── Captured requests (${requests.length}) ───${R}`);
    requests.forEach((r, i) => {
        const u = new url.URL(r.url);
        console.log(`  ${C.cyan}[${i}]${R} ${r.method} ${C.dim}${u.hostname}${R}${u.pathname}${u.search}`);
    });
}

async function replayOne(idx) {
    const r = requests[idx];
    if (!r) { console.log(`${C.red}[ERR] index ${idx} not found${R}`); return; }

    console.log(`\n${C.yellow}>> replaying [${idx}] ${r.method} ${r.url}${R}`);
    try {
        const res = await doRequest(r.method, r.url, {});
        const preview = res.body.length > 2000 ? res.body.substring(0, 2000) + '\n...' : res.body;
        console.log(`${C.green}[${res.status}]${R} ${C.dim}${res.headers['content-type'] || ''}${R}`);
        console.log(preview);
    } catch (e) {
        console.log(`${C.red}[ERR] ${e.message}${R}`);
    }
}

function startRepl() {
    showList();
    console.log(`\n${C.bold}Commands:${R} list | replay <idx> | auth | quit\n`);

    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: 'shopee> ' });
    rl.prompt();

    rl.on('line', async (line) => {
        const parts = line.trim().split(/\s+/);
        const cmd   = parts[0];

        if (cmd === 'list' || cmd === 'l') {
            showList();
        } else if (cmd === 'replay' || cmd === 'r') {
            await replayOne(parseInt(parts[1], 10));
        } else if (cmd === 'auth') {
            console.log(C.yellow + JSON.stringify(authHeaders, null, 2) + R);
        } else if (cmd === 'quit' || cmd === 'q') {
            process.exit(0);
        } else if (cmd !== '') {
            console.log(`unknown: ${cmd}`);
        }
        rl.prompt();
    });
}

// ── Main ───────────────────────────────────────────────────────────────────────
const args   = process.argv.slice(2);
const fileArg = args.indexOf('--file');

let inputStream = process.stdin;

if (fileArg !== -1 && args[fileArg + 1]) {
    inputStream = fs.createReadStream(args[fileArg + 1]);
}

const rl = readline.createInterface({ input: inputStream, crlfDelay: Infinity });

console.log(`${C.bold}[shopee-replay] listening for [REQ] lines…${R}`);

rl.on('line', (line) => {
    // Print raw line too (pass-through to terminal)
    if (!line.startsWith('[REQ]')) {
        process.stderr.write(line + '\n');
        return;
    }
    const json = line.replace(/^\[REQ\] /, '');
    if (json.startsWith('{')) {
        handleReq(json);
    } else {
        // Status/info line from hook install
        console.log(`${C.dim}[REQ] ${json}${R}`);
    }
});

rl.on('close', () => {
    console.log(`\n${C.bold}[shopee-replay] capture done — ${requests.length} requests, ${seen.size} unique paths${R}`);
    if (requests.length > 0) startRepl();
});
