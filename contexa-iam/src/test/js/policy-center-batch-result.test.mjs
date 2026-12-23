// The result of policies made together: the warning of roles that have an automatic policy already stands above the list,
// as text, and there is none without one.
// Run: node --test contexa-iam/src/test/js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { documentOf } from './mini-dom.mjs';

const SCRIPT = readFileSync(fileURLToPath(new URL('../../main/resources/static/contexa/js/policy-center.js',
    import.meta.url)), 'utf8');

function shown(warning) {
    const document = documentOf('<div id="batch-result-modal"><span id="br-title"></span><div id="br-body"></div></div>');
    document.addEventListener = () => {};
    const window = {addEventListener() {}, location: {pathname: '', search: ''}, ContexaConsole: {url: path => path}};
    const context = vm.createContext({window, document, location: window.location, console: {error() {}, warn() {}, log() {}},
        setTimeout, clearTimeout, URLSearchParams, Event: class {}});
    vm.runInContext(SCRIPT + '\nwindow.PolicyCenter = PolicyCenter;', context);
    window.PolicyCenter.BatchResult.show([{resourceIdentifier: '/orders', status: 'CREATED', policyName: 'Orders'}], 1, 1,
        warning);
    return document.querySelector('#br-body').children.map(block => block.textContent);
}

test('the warning stands above the policies made, as text', () => {
    const blocks = shown('Auto-policies already exist for roles: <b>ROLE_SALES</b>.');
    assert.equal(blocks.length, 2);
    assert.equal(blocks[0], 'Auto-policies already exist for roles: <b>ROLE_SALES</b>.');
    assert.match(blocks[1], /\/orders/);
});

test('without a warning only the policies are listed', () => {
    assert.equal(shown(undefined).length, 1);
});
