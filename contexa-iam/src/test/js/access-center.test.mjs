// The access center's script over the answers of its API: which permissions a role is saved with after searches, what
// becomes of an answer that comes after another user, group or role was chosen, when the save buttons can be pressed,
// how the users beyond the first page are reached, what is said before and after a save that opens addresses, what a
// role starts with when it is switched on, and that what was ticked and not saved stays while the lists are read again.
// Runs the script in a context of its own with the real messages of both languages.
// Run: node --test contexa-iam/src/test/js
// AC_SCRIPT=<path> runs it on another copy of the script.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';
import { documentOf } from './mini-dom.mjs';

const main = path => fileURLToPath(new URL('../../main/resources/' + path, import.meta.url));
const SCRIPT = process.env.AC_SCRIPT ?? main('static/contexa/js/access-center.js');
const PAGE = readFileSync(main('templates/contexa/admin/access-center.html'), 'utf8');
const API = '/contexa/admin/access-center/api/';

function words(language) {
    const map = {};
    const file = main('contexa/i18n/' + (language === 'ko' ? 'messages_ko.properties' : 'messages.properties'));
    for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
        const at = line.indexOf('=');
        if (line && !line.startsWith('#') && at > 0) {
            map[line.slice(0, at).trim()] = line.slice(at + 1).trim()
                .replace(/\\u([0-9a-f]{4})/gi, (match, code) => String.fromCharCode(parseInt(code, 16)));
        }
    }
    return map;
}

/** The words of the page as its template hands them to the script. */
function wordsOfThePage(language) {
    const messages = words(language);
    const block = PAGE.slice(PAGE.indexOf('<div id="i18nAccessCenter"'));
    const escape = text => text.replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    return [...block.slice(0, block.indexOf('>\n') < 0 ? block.indexOf('>\r') : block.indexOf('>\n'))
        .matchAll(/th:data-([\w-]+)="#\{([\w.]+)}"/g)]
        .map(([, name, key]) => {
            assert.ok(messages[key], `${language} has no words for ${key}`);
            return `data-${name}="${escape(messages[key])}"`;
        }).join(' ');
}

const settle = () => new Promise(resolve => setTimeout(resolve, 0));

/** The page with the script on it; answers(url, options) gives an answer, an Error to fail with, or a promise of one. */
function open(answers, language = 'en') {
    const document = documentOf('<meta name="_csrf" content="token"><meta name="_csrf_header" content="X-CSRF">'
        + '<div id="i18nAccessCenter" ' + wordsOfThePage(language) + '></div>'
        + ['user', 'group', 'role'].map(kind => `<div><input id="ac-${kind}-search" value=""></div>`
            + `<div id="ac-${kind}-list"></div><div id="ac-${kind}-detail"></div>`).join('')
        + '<div id="acOpenedTargets" class="hidden"><p id="acOpenedTargetsText"></p><ul id="acOpenedTargetsList"></ul></div>');
    const calls = [];
    const toasts = [];
    const window = {
        ContexaConsole: {
            fetchJson: async (url, options) => {
                const call = {url, body: options?.body ? JSON.parse(options.body) : null};
                calls.push(call);
                const answer = await answers(url, call.body);
                if (answer instanceof Error) throw answer;
                return answer === undefined ? null : JSON.parse(JSON.stringify(answer));
            },
        },
    };
    const context = vm.createContext({window, document, console: {warn() {}, error() {}, log() {}}, setTimeout, clearTimeout,
        showToast: (message, type) => toasts.push({message, type})});
    vm.runInContext(readFileSync(SCRIPT, 'utf8') + '\nwindow.AccessCenter = AccessCenter;', context);
    const handler = (el, name) => vm.runInContext('(function() {' + el.getAttribute(name) + '})', context).call(el);
    const find = selector => document.querySelector(selector);
    return {
        AccessCenter: window.AccessCenter, document, calls, toasts, find,
        all: selector => document.querySelectorAll(selector),
        tick(selector, checked) {
            const box = find(selector);
            assert.ok(box, 'no box ' + selector);
            box.checked = checked;
            handler(box, 'onchange');
        },
        press(selector) {
            const button = find(selector);
            assert.ok(button, 'no button ' + selector);
            if (button.disabled) return false;
            handler(button, 'onclick');
            return true;
        },
        posts: path => calls.filter(call => call.url === API + path && call.body),
    };
}

/** Promises answered by hand, in the order the test chooses. */
function waiting() {
    const open = new Map();
    return {
        of: url => new Promise(resolve => open.set(url, resolve)),
        answer: async (url, value) => {
            assert.ok(open.has(url), 'nobody asked for ' + url);
            open.get(url)(value);
            await settle();
        },
    };
}

const PERMISSIONS = [
    {id: 1, name: 'READ', friendlyName: 'Read'},
    {id: 2, name: 'URL_ORDERS', friendlyName: 'Orders'},
    {id: 3, name: 'URL_REPORTS', friendlyName: 'Reports'},
    {id: 4, name: 'URL_USERS', friendlyName: 'Users'},
];
const held = (...ids) => ids.map(id => PERMISSIONS.find(p => p.id === id) || {id, name: 'NEW_' + id});

/** The answers of the role tab, whose roles hold the permissions of the map. */
function roles(byRole, more = {}) {
    return (url, body) => {
        const detail = /roles\/(\d+)\/detail$/.exec(url);
        if (url in more) return typeof more[url] === 'function' ? more[url](body) : more[url];
        if (detail) return {id: Number(detail[1]), name: 'ROLE_' + detail[1], permissions: byRole[detail[1]]};
        if (url === API + 'all-permissions') return PERMISSIONS;
        if (url.endsWith('/permissions/check')) return {openedTargets: []};
        return body ? {success: true} : [];
    };
}

// ----- N-33: the permissions of a role are the ones chosen, whatever the search shows -----

test('a role is saved with every permission chosen, not only with the ones the search shows', async () => {
    const page = open(roles({7: held(1, 2, 3)}));
    await page.AccessCenter.Roles.selectRole('7');
    await settle();

    page.AccessCenter.Roles.filterPermissions('orders');
    page.AccessCenter.Roles.saveRolePermissions();
    await settle();
    assert.deepEqual(page.posts('roles/7/permissions')[0].body.permissionIds.map(Number).sort(), [1, 2, 3]);
});

test('a permission ticked or unticked in one search stays so through the next ones', async () => {
    const page = open(roles({7: held(1, 2, 3)}));
    await page.AccessCenter.Roles.selectRole('7');
    await settle();

    page.AccessCenter.Roles.filterPermissions('orders');
    page.tick('#ac-role-perms-grid input[value="2"]', false);
    page.AccessCenter.Roles.filterPermissions('users');
    page.tick('#ac-role-perms-grid input[value="4"]', true);
    page.AccessCenter.Roles.filterPermissions('nothing like this');
    page.AccessCenter.Roles.filterPermissions('');

    assert.deepEqual(page.all('#ac-role-perms-grid input:checked').map(box => box.value).sort(), ['1', '3', '4']);
    page.AccessCenter.Roles.saveRolePermissions();
    await settle();
    assert.deepEqual(page.posts('roles/7/permissions')[0].body.permissionIds.map(Number).sort(), [1, 3, 4]);
});

test('READ is always among them, and so is a permission made after the list was read', async () => {
    const page = open(roles({7: held(2, 99)}));
    await page.AccessCenter.Roles.selectRole('7');
    await settle();

    page.AccessCenter.Roles.saveRolePermissions();
    await settle();
    assert.deepEqual(page.posts('roles/7/permissions')[0].body.permissionIds.map(Number).sort((a, b) => a - b), [1, 2, 99]);
});

// ----- N-53: an answer that comes after another one was chosen is dropped -----

test('the role chosen last is the one shown and saved, whichever answer comes last', async () => {
    const later = waiting();
    const plain = roles({});
    const page = open((url, body) => (/roles\/\d+\/detail$/.test(url) ? later.of(url) : plain(url, body)));
    page.AccessCenter.Roles.selectRole('7');
    page.AccessCenter.Roles.selectRole('8');
    await settle();

    await later.answer(API + 'roles/8/detail', {id: 8, name: 'ROLE_8', permissions: held(1, 3)});
    await later.answer(API + 'roles/7/detail', {id: 7, name: 'ROLE_7', permissions: held(1, 2)});

    assert.match(page.find('#ac-role-detail').textContent, /ROLE_8/);
    page.AccessCenter.Roles.saveRolePermissions();
    await settle();
    assert.deepEqual(page.posts('roles/8/permissions')[0].body.permissionIds.map(Number).sort(), [1, 3]);
    assert.equal(page.posts('roles/7/permissions').length, 0);
});

test('a failure that comes late says nothing and does not take the place of what is shown', async () => {
    for (const [tab, select, kind] of [['Users', 'selectUser', 'user'], ['Groups', 'selectGroup', 'group'], ['Roles', 'selectRole', 'role']]) {
        const later = waiting();
        const page = open(url => (url.endsWith('/detail') ? later.of(url) : []));
        page.AccessCenter[tab][select]('7');
        page.AccessCenter[tab][select]('8');
        await settle();

        await later.answer(`${API}${kind}s/8/detail`, {id: 8, name: 'chosen last', username: 'last', permissions: []});
        await later.answer(`${API}${kind}s/7/detail`, new Error('gone'));

        assert.match(page.find(`#ac-${kind}-detail`).textContent, /chosen last/, tab);
        assert.deepEqual(page.toasts, [], tab);
    }
});

test('a user and a group chosen last are the ones shown, whichever answer comes last', async () => {
    for (const [tab, select, kind] of [['Users', 'selectUser', 'user'], ['Groups', 'selectGroup', 'group']]) {
        const later = waiting();
        const page = open(url => (url.endsWith('/detail') ? later.of(url) : []));
        page.AccessCenter[tab][select]('7');
        page.AccessCenter[tab][select]('8');
        await settle();

        await later.answer(`${API}${kind}s/8/detail`, {id: 8, name: 'chosen last', username: 'last'});
        await later.answer(`${API}${kind}s/7/detail`, {id: 7, name: 'chosen first', username: 'first'});

        assert.match(page.find(`#ac-${kind}-detail`).textContent, /chosen last/, tab);
        assert.doesNotMatch(page.find(`#ac-${kind}-detail`).textContent, /chosen first/, tab);
    }
});

const ROLE_OPTIONS = [{id: 5, name: 'ROLE_SALES', crudPermissions: ['READ', 'WRITE'],
    extraPermissions: [{id: 2, name: 'URL_ORDERS', guardsResource: true}, {id: 4, name: 'URL_USERS', guardsResource: false}]}];

test('the save buttons wait until what they save is drawn', async () => {
    for (const [tab, select, kind, crud, extra, button] of [
        ['Users', 'selectUser', 'user', 'ac-crud-cb', 'ac-extra-cb', '#ac-user-subtab-roles .ac-btn-save'],
        ['Groups', 'selectGroup', 'group', 'ac-grp-crud-cb', 'ac-grp-extra-cb', '#ac-group-detail .ac-btn-save']]) {
        const later = waiting();
        const page = open(url => {
            if (url.endsWith('/detail')) return {id: 8, name: 'n', username: 'u', directRoles: [{id: 5}], roles: [{id: 5}]};
            if (url.endsWith('/cruds')) return later.of(url);
            if (url.endsWith('all-roles')) return ROLE_OPTIONS;
            return url.endsWith('all-permissions') ? PERMISSIONS : [];
        });
        page.AccessCenter[tab][select]('8');
        await settle();
        assert.equal(page.find(button).disabled, true, tab + ': before the permissions given with the role are known');

        await later.answer(`${API}${kind}s/8/roles/5/cruds`, ['READ', 'URL_USERS']);

        assert.equal(page.find(button).disabled, false, tab);
        assert.deepEqual(page.all(`.${crud}:checked`).map(box => box.dataset.crud), ['READ'], tab);
        assert.deepEqual(page.all(`.${extra}:checked`).map(box => box.dataset.permId), ['4'], tab);
    }
});

test('nothing can be saved over what could not be read', async () => {
    for (const [tab, select, button] of [['Users', 'selectUser', '#ac-user-subtab-roles .ac-btn-save'],
        ['Groups', 'selectGroup', '#ac-group-detail .ac-btn-save']]) {
        const page = open(url => {
            if (url.endsWith('/detail')) return {id: 8, name: 'n', username: 'u', directRoles: [{id: 5}], roles: [{id: 5}]};
            if (url.endsWith('/cruds')) return new Error('down');
            if (url.endsWith('all-roles')) return ROLE_OPTIONS;
            return url.endsWith('all-permissions') ? PERMISSIONS : [];
        });
        page.AccessCenter[tab][select]('8');
        await settle();
        await settle();
        assert.equal(page.find(button).disabled, true, tab);
        assert.match(page.find('#ac-' + (tab === 'Users' ? 'user' : 'group') + '-roles-grid').textContent, /Failed to load roles/, tab);
    }
});

// ----- N-54: the users beyond the first page -----

const people = (from, to) => Array.from({length: to - from + 1}, (none, i) => ({id: from + i, username: 'user' + (from + i)}));

test('a list of more users than a page says how many there are and shows the next ones on demand', async () => {
    for (const [language, said] of [['en', '45'], ['ko', '전체 45명 중 20명']]) {
        const page = open(url => {
            const at = new URL('http://localhost' + url).searchParams;
            const from = Number(at.get('page') || 0) * 20;
            return {content: people(from + 1, Math.min(from + 20, 45)), totalElements: 45, totalPages: 3};
        }, language);
        await page.AccessCenter.Users.loadUsers('user');
        assert.ok(page.find('#ac-user-list').textContent.includes(said), page.find('#ac-user-list .ac-list-more')?.textContent);

        assert.ok(page.press('#ac-user-list .ac-list-more button'));
        await settle();
        assert.equal(page.all('#ac-user-list .ac-list-item').length, 40);
        assert.ok(page.press('#ac-user-list .ac-list-more button'));
        await settle();

        assert.deepEqual(page.all('#ac-user-list .ac-list-item').map(row => Number(row.dataset.userId)), people(1, 45).map(p => p.id));
        assert.equal(page.find('#ac-user-list .ac-list-more'), null);
        assert.ok(page.calls.every(call => call.url.includes('keyword=user')));
    }
});

test('a list that fits its page says nothing, and an earlier search that answers late is dropped', async () => {
    const later = waiting();
    const page = open(url => later.of(new URL('http://localhost' + url).searchParams.get('keyword')));
    page.AccessCenter.Users.loadUsers('a');
    page.AccessCenter.Users.loadUsers('ab');
    await settle();
    await later.answer('ab', {content: people(2, 2), totalElements: 1, totalPages: 1});
    await later.answer('a', {content: people(1, 9), totalElements: 9, totalPages: 1});

    assert.deepEqual(page.all('#ac-user-list .ac-list-item').map(row => row.dataset.userId), ['2']);
    assert.equal(page.find('#ac-user-list .ac-list-more'), null);
});

// ----- N-34: a permission taken out of a role does not close its resource -----

test('taking a permission that guards a resource out of a role given says that the resource can stay open', async () => {
    for (const [tab, select, box, extra] of [['Users', 'selectUser', 'userRole', 'ac-extra-cb'],
        ['Groups', 'selectGroup', 'groupRole', 'ac-grp-extra-cb']]) {
        const page = open(url => {
            if (url.endsWith('/detail')) return {id: 8, name: 'n', username: 'u', directRoles: [{id: 5}], roles: [{id: 5}]};
            if (url.endsWith('/cruds')) return ['READ', 'URL_ORDERS', 'URL_USERS'];
            if (url.endsWith('all-roles')) return ROLE_OPTIONS;
            return url.endsWith('all-permissions') ? PERMISSIONS : [];
        }, 'ko');
        page.AccessCenter[tab][select]('8');
        await settle();
        await settle();
        const note = page.find('.ac-role-card .ac-guard-note');
        assert.match(note.textContent, /이 역할의 자동 정책은/, tab);
        const shown = () => note.style.display !== 'none';

        assert.equal(shown(), false, tab + ': every permission of the role is given');
        page.tick(`.${extra}[data-perm-id="4"]`, false);
        assert.equal(shown(), false, tab + ': a permission that guards nothing');
        page.tick(`.${extra}[data-perm-id="2"]`, false);
        assert.equal(shown(), true, tab);
        page.tick(`.${extra}[data-perm-id="2"]`, true);
        assert.equal(shown(), false, tab);
        page.tick(`.${extra}[data-perm-id="2"]`, false);
        page.tick(`input[name="${box}"]`, false);
        assert.equal(shown(), false, tab + ': the role is not given');
    }
    const page = open(roles({7: held(1, 2)}), 'ko');
    await page.AccessCenter.Roles.selectRole('7');
    await settle();
    assert.match(page.find('#ac-role-detail').textContent, /자동 정책은 .*모두 함께 엽니다/);
});

// ----- N-62, N-35: what a save opens, and what it could not write -----

test('a save that leaves addresses without a policy asks first, and saves only when told to go on', async () => {
    const opens = {[API + 'roles/7/permissions/check']: {openedTargets: ['GET /orders', '/reports/<b>']},
        [API + 'roles/7/permissions']: {success: true, openedTargets: ['GET /orders']}};
    const page = open(roles({7: held(1, 2, 3)}, opens), 'ko');
    await page.AccessCenter.Roles.selectRole('7');
    await settle();
    page.tick('#ac-role-perms-grid input[value="2"]', false);

    page.AccessCenter.Roles.saveRolePermissions();
    await settle();
    assert.deepEqual(page.posts('roles/7/permissions/check')[0].body.permissionIds.map(Number).sort(), [1, 3]);
    assert.equal(page.find('#acOpenedTargets').classList.contains('hidden'), false);
    assert.match(page.find('#acOpenedTargetsText').textContent, /ROLE_7.*로그인한 모든 사용자/);
    assert.deepEqual(page.all('#acOpenedTargetsList li').map(row => row.textContent), ['GET /orders', '/reports/<b>']);
    assert.equal(page.posts('roles/7/permissions').length, 0);

    page.AccessCenter.answerOpenedTargets(false);
    await settle();
    assert.equal(page.find('#acOpenedTargets').classList.contains('hidden'), true);
    assert.equal(page.posts('roles/7/permissions').length, 0);
    assert.equal(page.find('#ac-role-detail .ac-btn-save').disabled, false);

    page.AccessCenter.Roles.saveRolePermissions();
    await settle();
    page.AccessCenter.answerOpenedTargets(true);
    await settle();
    assert.equal(page.posts('roles/7/permissions').length, 1);
    assert.ok(page.toasts.some(toast => toast.type === 'warning' && toast.message.includes('GET /orders')));
});

test('a save that opens nothing asks nothing, and says why the automatic policy could not be written', async () => {
    const page = open(roles({7: held(1, 2)}, {[API + 'roles/7/permissions']:
        {success: true, policyRefusal: 'Condition must be at most 2048 characters.'}}));
    await page.AccessCenter.Roles.selectRole('7');
    await settle();

    page.AccessCenter.Roles.saveRolePermissions();
    await settle();

    assert.equal(page.find('#acOpenedTargets').classList.contains('hidden'), true);
    assert.equal(page.posts('roles/7/permissions').length, 1);
    assert.ok(page.toasts.some(toast => toast.type === 'warning' && toast.message.includes('at most 2048 characters')));
});

// ----- giving a role: what it starts with, and what can be given -----

const TABS = [['Users', 'selectUser', 'user', 'users', 'userRole', 'ac-crud-cb', 'ac-extra-cb', '#ac-user-subtab-roles .ac-btn-save'],
    ['Groups', 'selectGroup', 'group', 'groups', 'groupRole', 'ac-grp-crud-cb', 'ac-grp-extra-cb', '#ac-group-detail .ac-btn-save']];
const ALL_PERMISSIONS = [...PERMISSIONS, {id: 11, name: 'WRITE'}, {id: 12, name: 'UPDATE'}, {id: 13, name: 'DELETE'}];

/** The answers of the user and group tabs over a store the test can change: the roles held by whoever is chosen. */
function holding(store) {
    return (url, body) => {
        if (body) return {success: true};
        if (url.endsWith('/detail')) {
            const held = store.held.map(id => ({id}));
            return {id: 8, name: 'n', username: 'u', directRoles: held, roles: held, groups: store.memberOf || [], ...store.detail};
        }
        if (url.endsWith('/cruds')) return store.given || ['READ'];
        if (url.endsWith('/all-roles')) return store.roles || ROLE_OPTIONS;
        if (url.endsWith('/all-permissions')) return store.permissions || ALL_PERMISSIONS;
        if (url.endsWith('/groups') || url.endsWith('/all-groups')) return store.groups || [];
        return url.includes('/users?') ? {content: [], totalElements: 0} : [];
    };
}

const settled = async () => { await settle(); await settle(); await settle(); };

test('a role switched on starts with every permission of the role, for a user and for a group', async () => {
    for (const [tab, select, kind, plural, role, crud, extra, button] of TABS) {
        const page = open(holding({held: []}));
        page.AccessCenter[tab][select]('8');
        await settled();
        page.tick(`input[name="${role}"]`, true);

        assert.deepEqual(page.all(`.${crud}:checked`).map(box => box.dataset.crud), ['READ', 'WRITE'], tab);
        assert.deepEqual(page.all(`.${extra}:checked`).map(box => box.dataset.permId), ['2', '4'], tab);
        assert.ok(page.press(button));
        await settled();
        assert.deepEqual(page.posts(`${plural}/8/roles`)[0].body.roleAssignments,
            [{roleId: 5, crudPermissions: ['READ', 'WRITE'], extraPermissionIds: [2, 4]}], tab);
    }
});

test('a permission that is not there any more has no chip to give it with', async () => {
    for (const [tab, select, , , , crud] of TABS) {
        const page = open(holding({held: [], permissions: [PERMISSIONS[0], {id: 11, name: 'WRITE'}]}));
        page.AccessCenter[tab][select]('8');
        await settled();
        assert.deepEqual(page.all(`.${crud}`).map(box => box.dataset.crud), ['READ', 'WRITE'], tab);
    }
});

// ----- what was ticked and not saved yet -----

test('a change not saved yet stays when the tab is opened again, over what others changed meanwhile', async () => {
    for (const [tab, select, , , role, crud, extra] of TABS) {
        const store = {held: [], given: ['READ']};
        const page = open(holding(store));
        page.AccessCenter[tab][select]('8');
        await settled();
        page.tick(`input[name="${role}"]`, true);
        page.tick(`.${extra}[data-perm-id="4"]`, false);
        page.AccessCenter.toggleExtraSection(page.find('.ac-extra-toggle'));

        store.permissions = [...ALL_PERMISSIONS, {id: 20, name: 'URL_NEW'}];
        page.AccessCenter[tab].init();
        await settled();

        assert.equal(page.find(`input[name="${role}"]`).checked, true, tab);
        assert.equal(page.find('.ac-role-card').getAttribute('data-active'), 'true', tab);
        assert.deepEqual(page.all(`.${crud}:checked`).map(box => box.dataset.crud), ['READ', 'WRITE'], tab);
        assert.deepEqual(page.all(`.${extra}:checked`).map(box => box.dataset.permId), ['2'], tab);
        assert.ok(page.find(`.${extra}[data-perm-id="20"]`), tab + ': the permission made meanwhile is there');
        assert.equal(page.find('.ac-extra-section').getAttribute('data-expanded'), 'true', tab);

        // the role was given meanwhile, by another administrator, with READ alone: what was not touched is what is stored
        store.held = [5];
        const other = open(holding(store));
        other.AccessCenter[tab][select]('8');
        await settled();
        assert.deepEqual(other.all(`.${crud}:checked`).map(box => box.dataset.crud), ['READ'], tab);
    }
});

test('saving the groups of a user keeps the roles ticked and not saved, and the other way round', async () => {
    const store = {held: [], groups: [{id: 20, name: 'Sales', enabled: true}, {id: 21, name: 'Staff', enabled: false}]};
    const page = open(holding(store));
    page.AccessCenter.Users.selectUser('8');
    await settled();
    assert.match(page.find('#ac-user-groups-grid').textContent, /StaffInactive|Staff Inactive/);
    page.tick('input[name="userRole"]', true);
    page.find('input[name="userGroup"]').checked = true;

    store.memberOf = [{id: 20, name: 'Sales'}];
    page.press('#ac-user-groups-save');
    await settled();
    assert.deepEqual(page.posts('users/8/groups')[0].body.groupIds, ['20']);
    assert.equal(page.find('input[name="userRole"]').checked, true);
    assert.equal(page.find('input[name="userGroup"]').checked, true);

    page.find('input[name="userGroup"]').checked = false;
    store.held = [5];
    store.given = ['READ', 'WRITE', 'URL_ORDERS', 'URL_USERS'];
    page.press('#ac-user-roles-save');
    await settled();
    assert.equal(page.posts('users/8/roles').length, 1);
    assert.equal(page.find('input[name="userGroup"]').checked, false, 'the group unticked and not saved');
    assert.equal(page.find('input[name="userRole"]').checked, true);
});

test('a group made while the page was open can be given, and is not lost with a save', async () => {
    const store = {held: [], groups: [{id: 20, name: 'Sales'}]};
    const page = open(holding(store));
    page.AccessCenter.Users.selectUser('8');
    await settled();

    store.groups = [...store.groups, {id: 22, name: 'Made since'}];
    store.memberOf = [{id: 22, name: 'Made since'}];
    page.AccessCenter.Users.init();
    await settled();

    assert.deepEqual(page.all('input[name="userGroup"]:checked').map(box => box.value), ['22']);
});

test('the permissions chosen for a role and its search stay when the tab is opened again', async () => {
    const held7 = {7: held(1, 2, 3)};
    const page = open(roles(held7));
    await page.AccessCenter.Roles.selectRole('7');
    await settled();
    page.tick('#ac-role-perms-grid input[value="2"]', false);
    page.tick('#ac-role-perms-grid input[value="4"]', true);
    page.find('#ac-role-perm-search').value = 'orders';

    held7[7] = held(1, 2);
    page.AccessCenter.Roles.init();
    await settled();
    assert.equal(page.find('#ac-role-perm-search').value, 'orders');
    assert.deepEqual(page.all('#ac-role-perms-grid input').map(box => box.value), ['2']);

    page.AccessCenter.Roles.saveRolePermissions();
    await settled();
    // 3 was taken out by another administrator meanwhile and was not touched here
    assert.deepEqual(page.posts('roles/7/permissions')[0].body.permissionIds.map(Number).sort(), [1, 4]);
});

test('the search of a list stays what its box says when the tab is opened again', async () => {
    const page = open(url => (url.endsWith('/groups') ? [{id: 1, name: 'Sales'}, {id: 2, name: 'Staff'}]
        : url.endsWith('/roles') ? [{id: 1, name: 'ROLE_A', permCount: 1}, {id: 2, name: 'ROLE_B', permCount: 1}]
            : {content: [], totalElements: 0}));
    page.find('#ac-user-search').value = 'kim';
    page.find('#ac-group-search').value = 'sal';
    page.find('#ac-role-search').value = 'role_b';
    for (const tab of ['Users', 'Groups', 'Roles']) page.AccessCenter[tab].init();
    await settled();

    assert.ok(page.calls.some(call => call.url.includes('keyword=kim')));
    assert.deepEqual(page.all('#ac-group-list .ac-list-item').map(row => row.dataset.groupId), ['1']);
    assert.deepEqual(page.all('#ac-role-list .ac-list-item').map(row => row.dataset.roleId), ['2']);
});

test('what cannot be read again leaves what is shown, with a word of it', async () => {
    let down = false;
    const store = holding({held: [5]});
    const page = open((url, body) => (down && url.endsWith('/detail') ? new Error('down') : store(url, body)));
    page.AccessCenter.Groups.selectGroup('8');
    await settled();
    down = true;
    page.AccessCenter.Groups.init();
    await settled();

    assert.ok(page.find('#ac-group-roles-grid .ac-role-card'));
    assert.equal(page.toasts.filter(toast => toast.type === 'error' && toast.message.includes('down')).length, 1);
});

// ----- what is switched off, what comes by a group, and what stays given -----

test('a role or a group that is switched off says so, and the roles of the groups of a user are told', async () => {
    const off = {...ROLE_OPTIONS[0], enabled: false};
    const page = open(holding({held: [], roles: [off], detail: {groupRoles: [
        {id: 5, name: 'ROLE_SALES', desc: 'Sells', enabled: true, groupName: 'Sales', groupEnabled: false},
        {id: 6, name: 'ROLE_STAFF', enabled: false, groupName: 'Staff', groupEnabled: true}]}}), 'ko');
    page.AccessCenter.Users.selectUser('8');
    await settled();

    assert.match(page.find('#ac-user-roles-grid .ac-role-card-name').textContent, /ROLE_SALES\s*비활성/);
    const rows = page.all('#ac-user-subtab-roles .ac-perm-item').map(row => row.textContent.replace(/\s+/g, ' '));
    assert.equal(rows.length, 2);
    assert.match(rows[0], /ROLE_SALES.*Sells.*\(Sales · 비활성\)/);
    assert.match(rows[1], /ROLE_STAFF.*비활성.*\(Staff\)/);

    const none = open(holding({held: []}), 'ko');
    none.AccessCenter.Users.selectUser('8');
    await settled();
    assert.equal(none.all('#ac-user-subtab-roles .ac-perm-item').length, 0);
});

test('who keeps a permission the role lost is told after the save', async () => {
    const page = open(roles({7: held(1, 2)}, {[API + 'roles/7/permissions']: {success: true, keptGrants: [
        {permissionName: 'URL_ORDERS', groups: ['개발본부'], accounts: ['kim', 'lee']}]}}), 'ko');
    await page.AccessCenter.Roles.selectRole('7');
    await settled();
    page.tick('#ac-role-perms-grid input[value="2"]', false);
    page.AccessCenter.Roles.saveRolePermissions();
    await settled();

    const told = page.toasts.filter(toast => toast.type === 'warning').map(toast => toast.message);
    assert.equal(told.length, 1);
    assert.match(told[0], /URL_ORDERS \(개발본부, kim, lee\)/);
});

test('the list of roles says the number of permissions a save left', async () => {
    let count = 2;
    const page = open(roles({7: held(1, 2)}, {[API + 'roles']: () => [{id: 7, name: 'ROLE_7', permCount: count}],
        [API + 'roles/7/permissions']: () => { count = 1; return {success: true}; }}));
    page.AccessCenter.Roles.init();
    await page.AccessCenter.Roles.selectRole('7');
    await settled();
    assert.match(page.find('#ac-role-list .ac-list-item-badge').textContent, /^2 /);
    page.AccessCenter.Roles.saveRolePermissions();
    await settled();
    assert.match(page.find('#ac-role-list .ac-list-item-badge').textContent, /^1 /);
});
