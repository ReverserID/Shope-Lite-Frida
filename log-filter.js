#!/usr/bin/env node
'use strict';

// Usage: frida ... | node log-filter.js
// Collapses ROOT/TELEMETRY spam, color-codes by tag, deduplicates consecutive repeats.

const readline = require('readline');

const R = '\x1b[0m';
const TAG_COLOR = {
    INIT:      '\x1b[1m\x1b[97m',   // bold white
    MOD:       '\x1b[97m',           // white
    HOOK:      '\x1b[35m',           // magenta
    SPS:       '\x1b[32m',           // green
    SPS_IO:    '\x1b[2m\x1b[32m',   // dim green
    SSL:       '\x1b[36m',           // cyan
    NATIVE:    '\x1b[34m',           // blue
    SPOOF:     '\x1b[33m',           // yellow
    MAPS:      '\x1b[34m',           // blue
    WEBVIEW:   '\x1b[1m\x1b[33m',   // bold yellow
    ROOT:      '\x1b[2m',            // dim
    TELEMETRY: '\x1b[2m',            // dim
    EMULATOR:  '\x1b[2m',            // dim
    WARN:      '\x1b[31m',           // red
    ERROR:     '\x1b[1m\x1b[31m',   // bold red
};

// These tags get batched — only a summary line printed per burst
const BATCH_TAGS = new Set(['ROOT', 'TELEMETRY', 'EMULATOR']);

let batch = {};           // tag -> { path -> count }  for batched tags
let batchTimer = null;

let lastKey  = '';        // dedup key for non-batch tags
let lastCount = 0;
let inlinePending = false;// true when last write had no trailing \n (waiting for dedup count)

function write(str) { process.stdout.write(str); }

function printBatch() {
    if (batchTimer) { clearTimeout(batchTimer); batchTimer = null; }
    for (const [tag, paths] of Object.entries(batch)) {
        const color = TAG_COLOR[tag] || '';
        const total = Object.values(paths).reduce((a, b) => a + b, 0);
        const uniq  = Object.keys(paths).length;
        // Show first 4 unique paths
        const preview = Object.keys(paths).slice(0, 4).join(', ') + (uniq > 4 ? ` … +${uniq - 4}` : '');
        write(`${color}[${tag}]${R}\x1b[2m checked ${total}x (${uniq} paths): ${preview}${R}\n`);
    }
    batch = {};
}

function scheduleBatchFlush() {
    if (batchTimer) clearTimeout(batchTimer);
    batchTimer = setTimeout(printBatch, 80);
}

function flushInline() {
    if (inlinePending) { write('\n'); inlinePending = false; }
}

function printLine(tag, msg) {
    // Flush any pending batch before printing non-batch
    if (Object.keys(batch).length) printBatch();

    const color = TAG_COLOR[tag] || '\x1b[37m';
    const key   = tag + '|' + msg;

    if (key === lastKey) {
        lastCount++;
        // Overwrite inline count suffix
        write(`\r${color}[${tag}] ${msg}${R}\x1b[2m (x${lastCount})${R}  `);
        inlinePending = true;
        return;
    }

    flushInline();
    lastKey   = key;
    lastCount = 1;
    write(`${color}[${tag}] ${msg}${R}`);
    inlinePending = true;
}

function handleLine(line) {
    const m = line.match(/^\[([A-Z0-9_]+)\] (.*)/);
    if (!m) {
        // Raw line (frida banner, errors, etc.)
        if (Object.keys(batch).length) printBatch();
        flushInline();
        lastKey = '';
        write(line + '\n');
        return;
    }

    const [, tag, msg] = m;

    if (BATCH_TAGS.has(tag)) {
        // Flush any inline pending for non-batch tag
        if (inlinePending && !BATCH_TAGS.has((lastKey.split('|')[0]))) {
            flushInline();
        }
        // Extract path token for summary
        const pm = msg.match(/\(([^)]+)\)/);
        const key = pm ? pm[1] : msg;
        if (!batch[tag]) batch[tag] = {};
        batch[tag][key] = (batch[tag][key] || 0) + 1;
        scheduleBatchFlush();
        return;
    }

    printLine(tag, msg);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', handleLine);
rl.on('close', () => {
    if (batchTimer) clearTimeout(batchTimer);
    printBatch();
    flushInline();
});
