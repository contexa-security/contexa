// The policy center's warning of a role whose holders lack the CRUD permissions chosen: the ones given the role and the
// ones that have it from a role above it are told apart, in the real messages of both languages.
// Run: node --test contexa-iam/src/test/js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { documentOf } from './mini-dom.mjs';

const main = path => fileURLToPath(new URL('../../main/resources/' + path, import.meta.url));

function word(language, key) {
    const file = readFileSync(main('contexa/i18n/' + (language === 'ko' ? 'messages_ko.properties' : 'messages.properties')), 'utf8');
    const line = file.split(/\r?\n/).find(one => one.startsWith(key + '='));
    assert.ok(line, `${language} has no words for ${key}`);
    return line.slice(key.length + 1).replace(/\\u([0-9a-f]{4})/gi, (match, code) => String.fromCharCode(parseInt(code, 16)));
}

async function warned(language, gaps, effect = 'ALLOW') {
    const document = documentOf(`<div id="i18nPolicyCenter" data-role-gap="${word(language, 'policy.center.js.role.gap')}" `
        + `data-role-gap-inherited="${word(language, 'policy.center.js.role.gap.inherited')}" `
        + `data-role-gap-deny="${word(language, 'policy.center.js.role.gap.deny')}" `
        + `data-role-gap-inherited-deny="${word(language, 'policy.center.js.role.gap.inherited.deny')}"></div>`
        + `<input id="qp-policy-effect" value="${effect}">`
        + '<div id="qp-role-gaps" class="hidden"></div>');
    document.addEventListener = () => {};
    const window = {addEventListener() {}, location: {pathname: '', search: ''},
        ContexaConsole: {url: path => path, fetchJson: async () => gaps}};
    const context = vm.createContext({window, document, location: window.location, console: {error() {}, warn() {}, log() {}},
        setTimeout, clearTimeout, URLSearchParams, Event: class {}});
    vm.runInContext(readFileSync(main('static/contexa/js/policy-center.js'), 'utf8') + '\nwindow.PolicyCenter = PolicyCenter;', context);
    const panel = window.PolicyCenter.QuickPanel;
    panel.selectedSpel = null;
    panel.selectedRoles = new Map([['1', 'ROLE_STAFF']]);
    panel._selectedCrudsPerResource = null;
    panel._selectedCruds = new Set(['WRITE']);
    await panel.updateRoleGaps();
    const box = document.querySelector('#qp-role-gaps');
    return {shown: !box.classList.contains('hidden'), lines: box.querySelectorAll('span').map(span => span.textContent)};
}

test('the holders by the role itself and by a role above it are told in lines of their own', async () => {
    const inherited = [{roleName: 'ROLE_MANAGER', groups: 2, accounts: 1}];
    const both = await warned('ko', [{roleName: 'ROLE_STAFF', groups: 3, accounts: 4, inherited}]);
    assert.equal(both.lines.length, 2);
    assert.match(both.lines[0], /^ROLE_STAFF: 그룹 3개와 계정 4개가 WRITE 권한 없이/);
    assert.match(both.lines[1], /^ROLE_STAFF: 역할 계층에서 윗역할 ROLE_MANAGER\(으\)로 이 역할을 물려받은 그룹 2개와 계정 1개에 WRITE 권한이 없습니다/);
    assert.doesNotMatch(both.lines[1], /\{\d}/);

    const onlyAbove = await warned('en', [{roleName: 'ROLE_STAFF', groups: 0, accounts: 0, inherited}]);
    assert.equal(onlyAbove.shown, true);
    assert.deepEqual(onlyAbove.lines.length, 1);
    assert.match(onlyAbove.lines[0], /^ROLE_STAFF: 2 group\(s\) and 1 account\(s\) have this role from ROLE_MANAGER, .* without WRITE\./);
    assert.doesNotMatch(onlyAbove.lines[0], /\{\d}/);
});

test('a DENY policy is told by the people it does not keep out', async () => {
    const gaps = [{roleName: 'ROLE_STAFF', groups: 3, accounts: 4, inherited: [{roleName: 'ROLE_MANAGER', groups: 2, accounts: 1}]}];
    const korean = await warned('ko', gaps, 'DENY');
    assert.match(korean.lines[0], /^ROLE_STAFF: 그룹 3개와 계정 4개가 WRITE 권한 없이 .* 막히지 않습니다/);
    assert.match(korean.lines[1], /윗역할 ROLE_MANAGER\(으\)로 .* 막히지 않습니다/);
    const english = await warned('en', gaps, 'DENY');
    english.lines.forEach(line => assert.match(line, /they are not kept out\./));
    english.lines.forEach(line => assert.doesNotMatch(line, /\{\d}/));
});

test('nothing is said when every holder has one of the permissions', async () => {
    assert.equal((await warned('en', [])).shown, false);
});
