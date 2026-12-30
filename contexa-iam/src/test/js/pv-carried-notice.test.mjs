// What a page did is said on the page it opens: the notice of a created or deleted case goes with the page that is left,
// so it is kept for the next one, which says it once. Runs the version screens' shared script in a context of its own.
// Run: node --test contexa-iam/src/test/js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const js = path => readFileSync(fileURLToPath(new URL('../../main/resources/static/contexa/js/admin/' + path, import.meta.url)),
    'utf8');

/** A page of the console: the shared script over a notice box and the storage of the browser's tab. */
function page(storage) {
    const said = [], opened = [];
    const box = { replaceChildren: (...nodes) => { said.length = 0; said.push(...nodes); } };
    const el = (tag, attributes, ...children) => ({ text: (attributes && attributes.text) || '', children,
        scrollIntoView: () => {} });
    const window = { ZT: { t: key => key, el }, sessionStorage: storage, location: { search: '', origin: 'http://localhost',
        pathname: '/contexa/admin/prompt-quality/cases', assign: address => opened.push(address) } };
    vm.runInContext(js('prompt-version/pv-common.js'), vm.createContext({ window, URLSearchParams, URL, Intl,
        document: { getElementById: id => (id === 'pv-notice' ? box : null), querySelector: () => null } }));
    const texts = node => [node.text, ...(node.children || []).flatMap(texts)].filter(Boolean);
    return { PV: window.PV, opened, said: () => said.flatMap(texts) };
}

function storage(fails = false) {
    const kept = new Map();
    const guard = run => { if (fails) throw new Error('no storage'); return run(); };
    return { getItem: key => guard(() => kept.get(key) ?? null), setItem: (key, value) => guard(() => { kept.set(key, value); }),
        removeItem: key => guard(() => { kept.delete(key); }) };
}

test('a notice kept for the next page is said there, once', () => {
    const tab = storage(), left = page(tab);
    left.PV.noticeOn('/contexa/admin/prompt-quality/cases', 'The case was deleted.');
    assert.deepEqual(left.opened, ['/contexa/admin/prompt-quality/cases']);

    const next = page(tab);
    next.PV.carriedNotice();
    assert.ok(next.said().includes('The case was deleted.'));

    const again = page(tab);
    again.PV.carriedNotice();
    assert.deepEqual(again.said(), []);
});

test('without the storage of the tab the page still opens and says nothing', () => {
    const left = page(storage(true));
    left.PV.noticeOn('/contexa/admin/prompt-quality/cases', 'The case was deleted.');
    left.PV.carriedNotice();
    assert.deepEqual(left.opened, ['/contexa/admin/prompt-quality/cases']);
    assert.deepEqual(left.said(), []);
});

test('the case screen leaves no page with a notice of its own', () => {
    const script = js('prompt-quality/cases.js');
    assert.doesNotMatch(script, /location\.assign/);
    assert.match(script, /PV\.carriedNotice\(\);\s*draw\(\);/);
});
