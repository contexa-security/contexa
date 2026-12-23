// The windows of the console open over the browser's window. The page card has a backdrop filter, which makes it the box
// a fixed element is placed in: a window written inside the card opens in the middle of the card, out of view on a long
// page. Reads the templates as text.
// Run: node --test contexa-iam/src/test/js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const resources = path => fileURLToPath(new URL('../../main/resources/' + path, import.meta.url));
const TEMPLATES = resources('templates/contexa/'), STYLES = resources('static/contexa/css/');
/** The classes the style sheets fix to the browser's window. */
const FIXED = new Set(['fixed', ...readdirSync(STYLES).filter(file => file.endsWith('.css'))
    .flatMap(file => [...readFileSync(STYLES + file, 'utf8').matchAll(/\.([\w-]+)\s*\{[^{}]*position:\s*fixed/g)])
    .map(rule => rule[1])]);
const VOID = new Set(['area', 'base', 'br', 'col', 'hr', 'img', 'input', 'link', 'meta', 'path', 'source', 'wbr']);
/** Windows that a script moves to the end of the page before it shows them (pv-common.js, confirmOverlay). */
const MOVED_BY_A_SCRIPT = ['pv-confirm-overlay'];

const attribute = (tag, name) => (tag.match(new RegExp('\\s' + name + '="([^"]*)"')) || [])[1] || '';

/** The ids of the windows of a page that stand inside an element of the class modern-card. */
function windowsInACard(html) {
    const markup = html.replace(/<!--[\s\S]*?-->/g, '').replace(/<(script|style)\b[^>]*>[\s\S]*?<\/\1>/g, '');
    const open = [], found = [];
    for (const [tag, closing, name] of markup.matchAll(/<(\/?)([a-zA-Z][\w:]*)(?:"[^"]*"|'[^']*'|[^>"'])*>/g)) {
        const element = name.toLowerCase();
        if (closing) {
            const at = open.map(parent => parent.element).lastIndexOf(element);
            if (at >= 0) open.length = at;
            continue;
        }
        const classes = attribute(tag, 'class').split(/\s+/);
        const isWindow = /position:\s*fixed/.test(attribute(tag, 'style')) || classes.some(one => FIXED.has(one));
        if (isWindow && open.some(parent => parent.card)) found.push(attribute(tag, 'id') || classes.join('.'));
        if (!VOID.has(element) && !tag.endsWith('/>')) open.push({ element, card: classes.includes('modern-card') });
    }
    return found;
}

test('a window inside the card is found, one beside it is not', () => {
    const window = '<div id="w" class="hidden" style="position:fixed;inset:0"><p>?</p></div>';
    assert.deepEqual(windowsInACard('<main><div class="modern-card"><input><br>' + window + '</div></main>'), ['w']);
    assert.deepEqual(windowsInACard('<main><div class="modern-card"><input><p>a</p></div>' + window + '</main>'), []);
    assert.deepEqual(windowsInACard('<div class="modern-card"><div class="ai-confirm-overlay"></div></div>'),
        ['ai-confirm-overlay']);
});

test('no window of the console is written inside the page card', () => {
    const pages = readdirSync(TEMPLATES, { recursive: true }).filter(file => file.endsWith('.html'));
    assert.ok(pages.length > 40, 'the templates are read');
    const inside = pages.flatMap(page => windowsInACard(readFileSync(TEMPLATES + page, 'utf8'))
        .filter(id => !MOVED_BY_A_SCRIPT.includes(id)).map(id => page + ' ' + id));
    assert.deepEqual(inside, []);
});
