// The card of a policy made from a request in words: what is sent is what the administrator wrote and chose, what is
// saved is the policy the server worked out, nothing is saved while something is open, and an answer that comes late
// does not take the place of a newer one. Runs the page script over elements that only keep what is put into them.
// Run: node --test contexa-iam/src/test/js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const SCRIPT = fileURLToPath(new URL('../../main/resources/static/contexa/js/policy-center.js', import.meta.url));

function element() {
    const classes = new Set();
    return {
        value: '', textContent: '', innerHTML: '', className: '', disabled: false, dataset: {}, style: {}, attributes: {},
        classList: {
            add: name => classes.add(name),
            remove: name => classes.delete(name),
            contains: name => classes.has(name),
            toggle: (name, on) => (on ? classes.add(name) : classes.delete(name)),
        },
        addEventListener: () => {},
        focus: () => {},
        querySelector: () => element(),
        querySelectorAll: () => [],
        setAttribute(name, value) { this.attributes[name] = value; },
        removeAttribute(name) { delete this.attributes[name]; },
    };
}

/** The page script, with a server that answers each address by the function given for it. */
function load(answers) {
    const elements = {};
    const calls = [];
    const toasts = [];
    const document = {
        activeElement: null,
        addEventListener: () => {},
        getElementById: id => (id === 'i18nPolicyCenter' ? null : (elements[id] ??= element())),
        querySelector: () => element(),
        querySelectorAll: () => [],
    };
    const window = { addEventListener: () => {}, confirm: () => true, location: { href: '', pathname: '', search: '' } };
    const fetch = async (path, options = {}) => {
        const body = options.body ? JSON.parse(options.body) : null;
        calls.push({ path, body });
        const key = Object.keys(answers).find(end => path.endsWith(end));
        const answer = key ? await answers[key](body) : [];
        return { ok: true, status: 200, json: async () => structuredClone(answer) };
    };
    const context = vm.createContext({
        window, document, fetch, AbortController, URLSearchParams, URL, setTimeout: () => 0, clearTimeout: () => {},
        console, history: { pushState: () => {} }, sessionStorage: { getItem: () => null, removeItem: () => {} },
        showToast: message => toasts.push(message),
    });
    vm.runInContext(readFileSync(SCRIPT, 'utf8') + '\nglobalThis.PolicyCenter = PolicyCenter;', context);
    const center = context.PolicyCenter;
    center.CreateFlow.selectedResource = { permissionId: '12', resourceId: '34' };
    const sent = end => calls.filter(call => call.path.endsWith(end)).map(call => call.body);
    return { center, ai: center.AI, elements: id => document.getElementById(id), sent, toasts };
}

const FINANCE = { id: 4, name: 'ROLE_FINANCE', description: 'Finance' };

function answer(request, over = {}) {
    const draft = {
        policyName: 'Items', description: request, effect: 'ALLOW', roles: [FINANCE], everyone: false,
        crudPermissions: ['READ'], conditions: [],
    };
    return {
        requirement: request, reading: { clauses: [{ who: ['finance'] }] }, target: {}, rows: [], questions: [],
        impossible: [], notices: [], draft, complete: true, preview: previewOf(draft), ...over,
    };
}

function previewOf(draft) {
    return { expression: 'e', situational: false, decisions: [], notices: [], policy: { policyName: draft.policyName, marked: 'server' } };
}

function open(key) {
    return { key, quote: 'infra', text: 'Which?', hint: null, options: [{ value: 'ONLY', label: 'Only these' }] };
}

const wait = () => new Promise(resolve => setImmediate(resolve));

test('a request is sent as it was written, with the resource chosen and nothing the page made of it', async () => {
    const { ai, elements, sent } = load({ '/interpret': body => answer(body.requirement) });
    elements('ai-query-input').value = '  Only finance may view it ';
    await ai.generate();
    assert.deepEqual(sent('/interpret'),
        [{ requirement: 'Only finance may view it', target: { permissionId: 12 }, reading: null, answers: {} }]);
    assert.equal(elements('ai-query-input').value, '  Only finance may view it ', 'making it again reads the same words');
    assert.equal(elements('ai-save-btn').disabled, false);
});

test('nothing can be saved while a question is open, and an answer goes back with the words read', async () => {
    const { ai, elements, sent } = load({
        '/interpret': body => (body.answers.heirs ? answer(body.requirement)
            : answer(body.requirement, { questions: [open('heirs')], complete: false, preview: null })),
    });
    elements('ai-query-input').value = 'Block infra';
    await ai.generate();
    assert.equal(elements('ai-save-btn').disabled, true);
    assert.equal(elements('ai-draft-section').classList.contains('hidden'), true, 'the draft is not the whole request yet');
    await ai.confirmSave();
    assert.equal(sent('/build-from-business-rule').length, 0);

    await ai.choose(open('heirs'), open('heirs').options[0]);
    assert.deepEqual(sent('/interpret')[1].answers, { heirs: 'ONLY' });
    assert.deepEqual(sent('/interpret')[1].reading, { clauses: [{ who: ['finance'] }] }, 'the model is not asked again');
    assert.equal(elements('ai-save-btn').disabled, false);

    await ai.takeBack(0);
    assert.deepEqual(sent('/interpret')[2].answers, {});
});

test('what is saved is the policy the server worked out for the card as it was changed', async () => {
    const { ai, elements, sent } = load({
        '/interpret': body => answer(body.requirement),
        '/interpret/preview': body => ({ draft: { ...body.draft, roles: [FINANCE] }, preview: previewOf(body.draft) }),
        '/build-from-business-rule': () => ({ id: 1 }),
    });
    elements('ai-query-input').value = 'Only finance';
    await ai.generate();
    ai._draft().policyName = 'Renamed';
    ai._change();
    await ai.confirmSave();
    await ai.executeSave();
    assert.deepEqual(sent('/build-from-business-rule'), [{ policyName: 'Renamed', marked: 'server' }]);
});

test('the action types come back when the policy takes them again', async () => {
    const { ai, elements, sent } = load({
        '/interpret': body => answer(body.requirement),
        '/interpret/preview': body => ({ draft: { ...body.draft, roles: [FINANCE] }, preview: previewOf(body.draft) }),
    });
    elements('ai-query-input').value = 'Only finance';
    await ai.generate();
    ai.toggleCrud('DELETE');
    await ai._settled();
    ai.changeEffect('DENY');
    await ai._settled();
    ai.toggleCrud('WRITE');
    ai.changeEffect('ALLOW');
    await ai._settled();
    assert.deepEqual(sent('/interpret/preview').map(body => body.draft.crudPermissions),
        [['READ', 'DELETE'], [], ['READ', 'DELETE']]);
});

test('the accounts that hold the role without the action type are told on the card and before it is saved', async () => {
    const lacking = accounts => [{ roleName: 'ROLE_FINANCE', groups: 1, accounts: accounts, inherited: [] }];
    const { ai, elements } = load({
        '/interpret': body => answer(body.requirement),
        '/interpret/preview': body => ({ draft: { ...answer('').draft, crudPermissions: body.draft.crudPermissions }, preview: previewOf(answer('').draft) }),
        'roleIds=4&crudPermissions=READ': () => lacking(2),
        'roleIds=4&crudPermissions=READ%2CWRITE': () => [],
    });
    elements('ai-query-input').value = 'finance only';
    await ai.generate();
    await ai._gaps.found;
    assert.match(elements('ai-role-gaps').innerHTML, /ROLE_FINANCE: 1 group\(s\) and 2 account\(s\) hold it without READ/);

    await ai.confirmSave();
    assert.match(elements('ai-confirm-warnings').innerHTML, /2 account\(s\) hold it without READ/);

    ai.toggleCrud('WRITE');
    await ai._settled();
    await ai._gaps.found;
    assert.equal(elements('ai-role-gaps').innerHTML, '');
});

test('the reason of a refused card is shown and the card cannot be saved', async () => {
    const { ai, elements } = load({
        '/interpret': body => answer(body.requirement),
        '/interpret/preview': () => { throw new Error('Choose a role.'); },
    });
    elements('ai-query-input').value = 'Only finance';
    await ai.generate();
    ai.removeRole(4);
    await ai._settled();
    assert.equal(elements('ai-refused-reason').textContent, 'Choose a role.');
    assert.equal(elements('ai-save-btn').disabled, true);
});

test('an answer that comes after a newer one is not shown', async () => {
    let release;
    const { ai, elements } = load({
        '/interpret': body => (body.requirement === 'first'
            ? new Promise(resolve => { release = () => resolve(answer('first')); }) : answer(body.requirement)),
    });
    elements('ai-query-input').value = 'first';
    const first = ai.generate();
    await wait();
    elements('ai-query-input').value = 'second';
    await ai.generate();
    release();
    await first;
    assert.equal(elements('ai-reading-request').textContent, 'second');
});

test('the approval of a policy waits for the check of that policy', async () => {
    let release;
    const report = id => ({ policyId: id, policyName: 'Policy ' + id, effect: 'DENY', expression: '', items: [], canApprove: true });
    const { center, elements } = load({
        '/1/ai-validation': () => new Promise(resolve => { release = () => resolve(report(1)); }),
        '/2/ai-validation': () => report(2),
    });
    const modal = center.AIValidationModal;
    await modal.open(2);
    assert.equal(elements('ai-validation-approve-btn').disabled, false);

    const first = modal.open(1);
    await wait();
    assert.equal(elements('ai-validation-approve-btn').disabled, true, 'the check of policy 1 has not answered');
    await modal.open(2);
    release();
    await first;
    assert.equal(elements('ai-validation-name').textContent, 'Policy 2');
    assert.match(elements('ai-validation-approve-form').action, /\/policies\/2\/approve$/);
});
