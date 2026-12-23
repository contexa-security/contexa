// The search over a role list of the hierarchy form: the role that was chosen stays chosen, also when the search does not
// find it. An emptied list would drop its relation from the hierarchy on the next save.
// Run: node --test contexa-iam/src/test/js
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const PAGE = readFileSync(fileURLToPath(new URL('../../main/resources/templates/contexa/admin/role-hierarchy-details.html',
    import.meta.url)), 'utf8');

function sourceOf(name) {
    const start = PAGE.indexOf('function ' + name + '(');
    assert.ok(start > 0, 'the page has no ' + name);
    return PAGE.slice(start, PAGE.indexOf('\n    }', start) + 6);
}

/** A select as a browser has it: writing its markup chooses the first option, and a value no option has chooses none. */
class Select {
    constructor() {
        this.classList = {contains: name => name === 'child-role'};
    }

    set innerHTML(markup) {
        this.options = [...markup.matchAll(/<option value="([^"]*)"[^>]*>([^<]*)/g)].map(([, value, text]) => {
            const option = {value, text, after: added => {
                this.options.splice(this.options.indexOf(option) + 1, 0, added);
            }};
            return option;
        });
        this.chosen = this.options[0];
    }

    get value() {
        return this.chosen ? this.chosen.value : '';
    }

    set value(value) {
        this.chosen = this.options.find(option => option.value === value);
    }

    get selectedOptions() {
        return this.chosen ? [this.chosen] : [];
    }
}

function form(chosen) {
    const select = new Select();
    const context = vm.createContext({_i18n: {selectParent: 'parent', selectChild: 'child'}, escapeHtml: text => text,
        getAllRolesFlat: () => ['ROLE_ADMIN', 'ROLE_DEVELOPER', 'ROLE_USER']
            .map(name => ({roleName: name, roleDesc: '', label: name}))});
    vm.runInContext(sourceOf('generateOptionsHtml') + sourceOf('filterSelectOptions'), context);
    const type = text => context.filterSelectOptions({value: text, closest: () => ({querySelector: () => select})});
    type('');
    select.value = chosen;
    return {select, type, names: () => select.options.map(option => option.value)};
}

test('the chosen role stays chosen while a search does not find it, and is there once', () => {
    const {select, type, names} = form('ROLE_DEVELOPER');
    type('ADMIN');
    assert.equal(select.value, 'ROLE_DEVELOPER');
    assert.deepEqual(names(), ['', 'ROLE_DEVELOPER', 'ROLE_ADMIN']);
    type('dev');
    assert.equal(select.value, 'ROLE_DEVELOPER');
    assert.deepEqual(names(), ['', 'ROLE_DEVELOPER']);
    type('');
    assert.equal(select.value, 'ROLE_DEVELOPER');
    assert.deepEqual(names(), ['', 'ROLE_ADMIN', 'ROLE_DEVELOPER', 'ROLE_USER']);
});

test('a search chooses no role by itself', () => {
    const {select, type, names} = form('');
    type('admin');
    assert.equal(select.value, '');
    assert.deepEqual(names(), ['', 'ROLE_ADMIN']);
});
