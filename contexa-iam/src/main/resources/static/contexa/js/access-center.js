/**
 * Access Center - Unified access management client logic
 * Tabs: Users, Groups, Roles, Overview
 */
const AccessCenter = {

    activeTab: 'users',
    searchDebounceTimer: null,

    _i18n: function(key, fallback) {
        var el = document.getElementById('i18nAccessCenter');
        if (el && el.dataset[key]) return el.dataset[key];
        return fallback || key;
    },

    getCsrfToken() {
        return document.querySelector('meta[name="_csrf"]')?.content;
    },

    getCsrfHeader() {
        return document.querySelector('meta[name="_csrf_header"]')?.content || 'X-CSRF-TOKEN';
    },

    // Escapes both quotes as well, since the result also fills attributes such as title and value.
    escapeHtml(str) {
        if (!str) return '';
        return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#039;');
    },

    toggleClearBtn(input) {
        const clearBtn = input.parentElement.querySelector('.ac-search-clear');
        if (clearBtn) clearBtn.style.display = input.value.trim() ? 'block' : 'none';
    },

    clearSearch(clearBtn) {
        const input = clearBtn.parentElement.querySelector('.ac-search-input');
        if (input) {
            input.value = '';
            input.dispatchEvent(new Event('input'));
            clearBtn.style.display = 'none';
            input.focus();
        }
    },

    switchTab(tab) {
        this.activeTab = tab;

        document.querySelectorAll('.ac-tab-btn').forEach(btn => btn.classList.remove('active'));
        document.querySelectorAll('.ac-tab-content').forEach(c => c.classList.remove('active'));

        const btns = document.querySelectorAll('.ac-tab-btn');
        const tabMap = { users: 0, groups: 1, roles: 2, overview: 3 };
        if (btns[tabMap[tab]]) btns[tabMap[tab]].classList.add('active');

        const content = document.getElementById('ac-tab-' + tab);
        if (content) content.classList.add('active');

        if (tab === 'users') this.Users.init();
        else if (tab === 'groups') this.Groups.init();
        else if (tab === 'roles') this.Roles.init();
    },

    // How often each panel has been asked for, by its name.
    _asked: {},

    // Says for one look-up of a panel whether it is still the last one: an answer or a failure of an earlier one, for
    // a user, group or role no longer chosen, is dropped.
    ask(panel) {
        const number = this._asked[panel] = (this._asked[panel] || 0) + 1;
        return () => this._asked[panel] === number;
    },

    setSaveEnabled(buttonId, enabled) {
        const button = document.getElementById(buttonId);
        if (button) button.disabled = !enabled;
    },

    postJson(url, body) {
        return this.fetchJson(url, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                [this.getCsrfHeader()]: this.getCsrfToken()
            },
            body: JSON.stringify(body)
        });
    },

    // The permissions each of the roles was given with to the user or group (holder: 'users' or 'groups'), by role.
    async givenPermissions(holder, holderId, roleIds) {
        const given = await Promise.all(roleIds.map(roleId => this.fetchJson('/contexa/admin/access-center/api/'
            + holder + '/' + encodeURIComponent(holderId) + '/roles/' + encodeURIComponent(roleId) + '/cruds')));
        return new Map(roleIds.map((roleId, index) => [String(roleId), given[index]]));
    },

    // What a role card says while a permission of the role that guards a resource is not given: the automatic policy of
    // the role asks for the role and for any one of its permissions.
    guardNoteHtml(role) {
        const guarding = (role.extraPermissions || []).filter(p => p.guardsResource).map(p => p.id);
        if (!guarding.length) return '';
        return '<div class="ac-guard-note" data-guard-ids="' + this.escapeHtml(guarding.join(',')) + '" style="display:none;">' +
            '<i class="fas fa-info-circle"></i><span>' +
            this.escapeHtml(this._i18n('guardNote', 'The automatic policy of this role opens every resource the role guards together. The resource of a permission you leave out can stay open while any other permission of the role is given.')) +
            '</span></div>';
    },

    updateGuardNote(card) {
        const note = card && card.querySelector('.ac-guard-note');
        if (!note) return;
        const guarding = note.dataset.guardIds.split(',');
        const leftOut = card.getAttribute('data-active') === 'true'
            && Array.from(card.querySelectorAll('.ac-extra-cb, .ac-grp-extra-cb'))
                .some(cb => guarding.includes(cb.dataset.permId) && !cb.checked);
        note.style.display = leftOut ? '' : 'none';
    },

    /** The first ones, and how many more there are: a message on the screen is not a list. */
    shortened(targets) {
        return targets.slice(0, 10).join(', ') + (targets.length > 10 ? ' +' + (targets.length - 10) : '');
    },

    _answerOpenedTargets: null,

    // Asks whether to save although the addresses are left without a policy; answers true to go on.
    confirmOpenedTargets(roleName, targets) {
        const modal = document.getElementById('acOpenedTargets');
        document.getElementById('acOpenedTargetsText').textContent =
            this._i18n('openedText', 'Saving the permissions of {0} leaves these without a policy: they open to every signed-in user.')
                .replace('{0}', () => roleName);
        document.getElementById('acOpenedTargetsList').innerHTML =
            targets.map(target => '<li>' + this.escapeHtml(target) + '</li>').join('');
        modal.classList.remove('hidden');
        modal.classList.add('flex');
        return new Promise(resolve => { this._answerOpenedTargets = resolve; });
    },

    answerOpenedTargets(goOn) {
        const modal = document.getElementById('acOpenedTargets');
        modal.classList.add('hidden');
        modal.classList.remove('flex');
        const answer = this._answerOpenedTargets;
        this._answerOpenedTargets = null;
        if (answer) answer(goOn);
    },

    // The shared console call (console-net.js): the context path, a Zero Trust challenge, and the server's reason
    // (or a sentence saying the server could not be reached) as the message of the error.
    async fetchJson(url, options) {
        if (window.ContexaConsole) {
            return window.ContexaConsole.fetchJson(url, options);
        }
        const resp = await fetch(url, options);
        if (!resp.ok) {
            const text = await resp.text();
            throw new Error(text || ('HTTP ' + resp.status));
        }
        const contentType = resp.headers.get('content-type') || '';
        return contentType.includes('application/json') ? resp.json() : null;
    },

    Users: {
        selectedUserId: null,
        activeSubTab: 'groups',
        userDetailCache: null,
        allGroupsCache: null,
        allRolesCache: null,
        PAGE_SIZE: 20,
        _keyword: '',
        _page: 0,
        _users: [],
        _total: 0,

        init() {
            this.loadUsers('');
        },

        onSearch(keyword) {
            clearTimeout(AccessCenter.searchDebounceTimer);
            AccessCenter.searchDebounceTimer = setTimeout(() => {
                this.loadUsers(keyword.trim());
            }, 300);
        },

        fetchUsers(keyword, page) {
            return AccessCenter.fetchJson('/contexa/admin/access-center/api/users?keyword=' + encodeURIComponent(keyword) +
                '&page=' + page + '&size=' + this.PAGE_SIZE);
        },

        async loadUsers(keyword) {
            const isLast = AccessCenter.ask('userList');
            const listEl = document.getElementById('ac-user-list');
            listEl.innerHTML =
                '<div class="ac-loading">' +
                '<i class="fas fa-spinner fa-spin"></i>' +
                '<p>' + AccessCenter._i18n('searching', 'Searching...') + '</p>' +
                '</div>';

            try {
                const data = await this.fetchUsers(keyword, 0);
                if (!isLast()) return;
                this._keyword = keyword;
                this._page = 0;
                this._users = data.content || [];
                this._total = data.totalElements || 0;
                this.renderUserList(this._users);
            } catch (e) {
                if (!isLast()) return;
                listEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-exclamation-triangle"></i>' +
                    '<p>' + AccessCenter._i18n('usersLoadFailed', 'Failed to load users.') + '</p>' +
                    '</div>';
                showToast(AccessCenter._i18n('userSearchFailed', 'User search failed') + ': ' + e.message, 'error');
            }
        },

        // The next page of the search shown, put below the users already listed.
        async loadMoreUsers() {
            const isLast = AccessCenter.ask('userList');
            const button = document.querySelector('#ac-user-list .ac-list-more button');
            if (button) button.disabled = true;
            try {
                const data = await this.fetchUsers(this._keyword, this._page + 1);
                if (!isLast()) return;
                this._page++;
                const listed = new Set(this._users.map(u => String(u.id)));
                const next = data.content || [];
                this._users = this._users.concat(next.filter(u => !listed.has(String(u.id))));
                // A page with nobody on it is the end of the list, however many were counted before.
                this._total = next.length ? (data.totalElements || 0) : this._users.length;
                this.renderUserList(this._users);
            } catch (e) {
                if (!isLast()) return;
                if (button) button.disabled = false;
                showToast(AccessCenter._i18n('userSearchFailed', 'User search failed') + ': ' + e.message, 'error');
            }
        },

        renderUserList(users) {
            const listEl = document.getElementById('ac-user-list');
            if (!users.length) {
                listEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-search"></i>' +
                    '<p>' + AccessCenter._i18n('noSearchResults', 'No results found.') + '</p>' +
                    '</div>';
                return;
            }

            listEl.innerHTML = users.map(u =>
                '<div class="ac-list-item' + (String(this.selectedUserId) === String(u.id) ? ' selected' : '') + '" ' +
                'data-user-id="' + AccessCenter.escapeHtml(u.id) + '">' +
                '<div class="ac-list-item-icon user-icon"><i class="fas fa-user"></i></div>' +
                '<div class="ac-list-item-info">' +
                '<div class="ac-list-item-name">' + AccessCenter.escapeHtml(u.name || u.username) + '</div>' +
                '<div class="ac-list-item-sub">' + AccessCenter.escapeHtml(u.username) +
                (u.email ? ' / ' + AccessCenter.escapeHtml(u.email) : '') + '</div>' +
                '</div>' +
                '</div>'
            ).join('') + (this._total > users.length ? this.moreUsersHtml(users.length) : '');
            listEl.querySelectorAll('.ac-list-item').forEach(item => {
                item.addEventListener('click', () => this.selectUser(item.dataset.userId));
            });
        },

        moreUsersHtml(shown) {
            return '<div class="ac-list-more"><p>' +
                AccessCenter.escapeHtml(AccessCenter._i18n('usersShown', 'Showing {1} of {0} users. Search, or show more.')
                    .replace('{0}', this._total).replace('{1}', shown)) + '</p>' +
                '<button type="button" onclick="AccessCenter.Users.loadMoreUsers()"><i class="fas fa-chevron-down"></i> ' +
                AccessCenter.escapeHtml(AccessCenter._i18n('usersMore', 'Show more')) + '</button></div>';
        },

        async selectUser(userId) {
            const isLast = AccessCenter.ask('userDetail');
            const targetId = String(userId);
            this.selectedUserId = targetId;

            const allItems = document.querySelectorAll('#ac-user-list .ac-list-item');
            const matchedIds = [];
            allItems.forEach(el => {
                const itemId = el.getAttribute('data-user-id');
                const matched = itemId === targetId;
                el.classList.toggle('selected', matched);
                if (matched) matchedIds.push(itemId);
            });
            if (matchedIds.length > 1) {
                console.warn('[AccessCenter.Users.selectUser] multi-select detected for targetId=', targetId,
                    'matchedIds=', matchedIds);
            }

            const detailEl = document.getElementById('ac-user-detail');
            detailEl.innerHTML =
                '<div class="ac-loading">' +
                '<i class="fas fa-spinner fa-spin"></i>' +
                '<p>' + AccessCenter._i18n('userLoading', 'Loading user info...') + '</p>' +
                '</div>';
            detailEl.classList.add('active');

            try {
                const data = await AccessCenter.fetchJson(
                    '/contexa/admin/access-center/api/users/' + encodeURIComponent(userId) + '/detail'
                );
                if (!isLast()) return;
                this.userDetailCache = data;
                this.renderUserDetail(data, isLast);
            } catch (e) {
                if (!isLast()) return;
                detailEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-exclamation-triangle"></i>' +
                    '<p>' + AccessCenter._i18n('userLoadFailed', 'Failed to load user info.') + '</p>' +
                    '</div>';
                showToast(AccessCenter._i18n('userDetailFailed', 'User detail query failed') + ': ' + e.message, 'error');
            }
        },

        renderUserDetail(data, isLast) {
            const detailEl = document.getElementById('ac-user-detail');
            detailEl.classList.add('active');

            let html =
                '<div class="ac-detail-header">' +
                '<div class="ac-detail-avatar user-avatar"><i class="fas fa-user"></i></div>' +
                '<div class="ac-detail-title">' +
                '<div class="ac-detail-name">' + AccessCenter.escapeHtml(data.name || data.username) + '</div>' +
                '<div class="ac-detail-desc">' + AccessCenter.escapeHtml(data.username) +
                (data.email ? ' / ' + AccessCenter.escapeHtml(data.email) : '') + '</div>' +
                '</div>' +
                '</div>';

            html += '<div class="ac-detail-body">';

            html +=
                '<div class="ac-user-meta">' +
                '<div class="ac-meta-item">' +
                '<span class="ac-meta-label">' + AccessCenter._i18n('labelUsername', 'Username') + '</span>' +
                '<span class="ac-meta-value">' + AccessCenter.escapeHtml(data.username) + '</span>' +
                '</div>' +
                '<div class="ac-meta-item">' +
                '<span class="ac-meta-label">' + AccessCenter._i18n('labelName', 'Name') + '</span>' +
                '<span class="ac-meta-value">' + AccessCenter.escapeHtml(data.name || '-') + '</span>' +
                '</div>' +
                '<div class="ac-meta-item">' +
                '<span class="ac-meta-label">' + AccessCenter._i18n('labelEmail', 'Email') + '</span>' +
                '<span class="ac-meta-value">' + AccessCenter.escapeHtml(data.email || '-') + '</span>' +
                '</div>' +
                '<div class="ac-meta-item">' +
                '<span class="ac-meta-label">' + AccessCenter._i18n('labelStatus', 'Status') + '</span>' +
                '<span class="ac-meta-value">' + AccessCenter.escapeHtml(data.enabled === false ? AccessCenter._i18n('statusInactive', 'Inactive') : AccessCenter._i18n('statusActive', 'Active')) + '</span>' +
                '</div>' +
                '</div>';

            html +=
                '<nav class="ac-subtab-nav">' +
                '<button type="button" class="ac-subtab-btn' + (this.activeSubTab === 'groups' ? ' active' : '') + '" ' +
                'onclick="AccessCenter.Users.switchSubTab(\'groups\')"><i class="fas fa-layer-group"></i> ' + AccessCenter._i18n('tabMemberGroups', 'Member Groups') + '</button>' +
                '<button type="button" class="ac-subtab-btn' + (this.activeSubTab === 'roles' ? ' active' : '') + '" ' +
                'onclick="AccessCenter.Users.switchSubTab(\'roles\')"><i class="fas fa-user-shield"></i> ' + AccessCenter._i18n('tabDirectRoles', 'Direct Roles') + '</button>' +
                '<button type="button" class="ac-subtab-btn' + (this.activeSubTab === 'perms' ? ' active' : '') + '" ' +
                'onclick="AccessCenter.Users.switchSubTab(\'perms\')"><i class="fas fa-key"></i> ' + AccessCenter._i18n('tabEffectivePerms', 'Effective Permissions') + '</button>' +
                '</nav>';

            html += '<div id="ac-user-subtab-groups" class="ac-subtab-content' + (this.activeSubTab === 'groups' ? ' active' : '') + '">';
            html +=
                '<div class="ac-section-header">' +
                '<h4>' + AccessCenter._i18n('sectionMemberGroups', 'Manage Member Groups') + '</h4>' +
                '<button type="button" id="ac-user-groups-save" class="ac-btn-save" disabled onclick="AccessCenter.Users.saveGroups()">' +
                '<i class="fas fa-save"></i> ' + AccessCenter._i18n('btnSave', 'Save') + '</button>' +
                '</div>';
            html += '<div id="ac-user-groups-grid" class="ac-checkbox-grid">';
            html += '<div class="ac-spinner"><i class="fas fa-spinner fa-spin"></i> ' + AccessCenter._i18n('groupsLoading', 'Loading groups...') + '</div>';
            html += '</div>';
            html += '</div>';

            html += '<div id="ac-user-subtab-roles" class="ac-subtab-content' + (this.activeSubTab === 'roles' ? ' active' : '') + '">';
            html +=
                '<div class="ac-section-header">' +
                '<h4>' + AccessCenter._i18n('sectionDirectRoles', 'Manage Direct Roles') + '</h4>' +
                '<button type="button" id="ac-user-roles-save" class="ac-btn-save" disabled onclick="AccessCenter.Users.saveRoles()">' +
                '<i class="fas fa-save"></i> ' + AccessCenter._i18n('btnSave', 'Save') + '</button>' +
                '</div>';
            html += '<div id="ac-user-roles-grid" class="ac-checkbox-grid">';
            html += '<div class="ac-spinner"><i class="fas fa-spinner fa-spin"></i> ' + AccessCenter._i18n('rolesLoading', 'Loading roles...') + '</div>';
            html += '</div>';
            html += '</div>';

            html += '<div id="ac-user-subtab-perms" class="ac-subtab-content' + (this.activeSubTab === 'perms' ? ' active' : '') + '">';
            html +=
                '<div class="ac-section-header">' +
                '<h4>' + AccessCenter._i18n('sectionEffectivePerms', 'Effective Permissions (Read-only)') + '</h4>' +
                '</div>';
            html += '<div id="ac-user-perms-list">';
            this.renderPermissionsInline(data.permissions || []);
            html += '</div>';
            html += '</div>';

            html += '</div>'; // ac-detail-body
            detailEl.innerHTML = html;

            const permsListEl = document.getElementById('ac-user-perms-list');
            if (permsListEl) {
                permsListEl.innerHTML = this.buildPermissionsHtml(data.permissions || []);
            }

            this.loadAllGroups(isLast);
            this.loadAllRoles(isLast);
        },

        buildPermissionsHtml(permissions) {
            if (!permissions.length) {
                return '<div class="ac-empty" style="min-height:120px;"><i class="fas fa-key"></i><p>' + AccessCenter._i18n('noEffectivePerms', 'No effective permissions.') + '</p></div>';
            }
            return permissions.map(p => {
                let sourceClass = 'direct';
                let sourceLabel = AccessCenter._i18n('sourceDirect', 'Direct');
                if (p.source === 'group') { sourceClass = 'group'; sourceLabel = AccessCenter._i18n('sourceGroup', 'Group'); }
                else if (p.source === 'hierarchy') { sourceClass = 'hierarchy'; sourceLabel = AccessCenter._i18n('sourceHierarchy', 'Hierarchy'); }

                return '<div class="ac-perm-item">' +
                    '<div style="flex:1;min-width:0;">' +
                    '<div class="ac-perm-name" title="' + AccessCenter.escapeHtml(p.name || '') + '">' + AccessCenter.escapeHtml(p.friendlyName || p.name || p.permissionName) + '</div>' +
                    (p.description ? '<div class="ac-perm-desc">' + AccessCenter.escapeHtml(p.description) + '</div>' : '') +
                    '</div>' +
                    '<span class="ac-source-badge ' + sourceClass + '">' + sourceLabel +
                    (p.sourceName ? ' (' + AccessCenter.escapeHtml(p.sourceName) + ')' : '') + '</span>' +
                    '</div>';
            }).join('');
        },

        switchSubTab(tab) {
            this.activeSubTab = tab;
            document.querySelectorAll('.ac-subtab-btn').forEach(b => b.classList.remove('active'));
            document.querySelectorAll('.ac-subtab-content').forEach(c => c.classList.remove('active'));

            const btnIdx = { groups: 0, roles: 1, perms: 2 };
            const btns = document.querySelectorAll('#ac-user-detail .ac-subtab-btn');
            if (btns[btnIdx[tab]]) btns[btnIdx[tab]].classList.add('active');

            const contentEl = document.getElementById('ac-user-subtab-' + tab);
            if (contentEl) contentEl.classList.add('active');
        },

        async loadAllGroups(isLast) {
            const gridEl = document.getElementById('ac-user-groups-grid');
            if (!gridEl) return;

            try {
                if (!this.allGroupsCache) {
                    this.allGroupsCache = await AccessCenter.fetchJson('/contexa/admin/access-center/api/all-groups');
                }
                if (!isLast()) return;
                const userGroups = (this.userDetailCache?.groups || []).map(g => String(g.id));
                this.renderGroupCheckboxes(this.allGroupsCache || [], userGroups, gridEl);
                AccessCenter.setSaveEnabled('ac-user-groups-save', true);
            } catch (e) {
                if (!isLast()) return;
                gridEl.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-exclamation-triangle"></i><p>' + AccessCenter._i18n('groupsLoadFailed', 'Failed to load groups.') + '</p></div>';
            }
        },

        renderGroupCheckboxes(allGroups, userGroupIds, container) {
            if (!allGroups.length) {
                container.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-layer-group"></i><p>' + AccessCenter._i18n('noGroupsRegistered', 'No groups registered.') + '</p></div>';
                return;
            }
            container.innerHTML = allGroups.map(g => {
                const checked = userGroupIds.includes(String(g.id));
                return '<label class="ac-checkbox-item' + (checked ? ' checked' : '') + '">' +
                    '<input type="checkbox" name="userGroup" value="' + AccessCenter.escapeHtml(g.id) + '"' +
                    (checked ? ' checked' : '') +
                    ' onchange="this.parentElement.classList.toggle(\'checked\', this.checked)">' +
                    '<div><div>' + AccessCenter.escapeHtml(g.name) + '</div>' +
                    (g.description ? '<div class="ac-checkbox-desc">' + AccessCenter.escapeHtml(g.description) + '</div>' : '') +
                    '</div></label>';
            }).join('');
        },

        async loadAllRoles(isLast) {
            const gridEl = document.getElementById('ac-user-roles-grid');
            if (!gridEl) return;

            try {
                const directRoles = (this.userDetailCache?.directRoles || []).map(r => String(r.id));
                const given = AccessCenter.givenPermissions('users', this.selectedUserId, directRoles);
                given.catch(() => {}); // told below, once the roles are there too
                const [roles, allPerms] = await Promise.all([
                    AccessCenter.fetchJson('/contexa/admin/access-center/api/all-roles'),
                    AccessCenter.fetchJson('/contexa/admin/access-center/api/all-permissions')
                ]);
                const givenByRole = await given;
                if (!isLast()) return;
                this.allRolesCache = roles || [];
                const crudNames = new Set(['READ', 'WRITE', 'UPDATE', 'DELETE']);
                this.allExtraPermsCache = (allPerms || []).filter(p => !crudNames.has(p.name));
                this.renderRoleCheckboxes(this.allRolesCache, directRoles, gridEl, givenByRole);
                AccessCenter.setSaveEnabled('ac-user-roles-save', true);
            } catch (e) {
                if (!isLast()) return;
                gridEl.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-exclamation-triangle"></i><p>' + AccessCenter._i18n('rolesLoadFailed', 'Failed to load roles.') + '</p></div>';
            }
        },

        renderRoleCheckboxes(allRoles, directRoleIds, container, givenByRole) {
            if (!allRoles.length) {
                container.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-user-shield"></i><p>' + AccessCenter._i18n('noRolesRegistered', 'No roles registered.') + '</p></div>';
                return;
            }
            var self = this;
            const allCruds = ['READ', 'WRITE', 'UPDATE', 'DELETE'];
            const crudLabels = { READ: 'Read', WRITE: 'Write', UPDATE: 'Update', DELETE: 'Delete' };
            const crudIcons = { READ: 'fa-eye', WRITE: 'fa-plus', UPDATE: 'fa-pen', DELETE: 'fa-trash' };
            const crudColors = { READ: '#4ade80', WRITE: '#60a5fa', UPDATE: '#fbbf24', DELETE: '#f87171' };

            const allExtras = self.allExtraPermsCache || [];

            container.innerHTML = allRoles.map(r => {
                const checked = directRoleIds.includes(String(r.id));
                const mappedCruds = new Set(r.crudPermissions || []);
                const mappedExtraIds = new Set((r.extraPermissions || []).map(p => String(p.id)));

                const crudHtml = allCruds.map(c => {
                    const isRead = c === 'READ';
                    const color = crudColors[c];
                    const isMapped = mappedCruds.has(c);
                    return '<label class="ac-crud-chip' + (isMapped && !isRead ? ' mapped' : '') + '" data-crud="' + c + '" title="' + c + (isMapped && !isRead ? ' — ' + AccessCenter._i18n('mappedToRole', 'mapped to role') : '') + '">' +
                        '<input type="checkbox" class="ac-crud-cb" data-role-id="' + r.id + '" data-crud="' + c + '"' +
                        (isRead ? ' checked disabled' : (isMapped ? ' checked' : '')) +
                        '>' +
                        '<span class="ac-crud-chip-body" style="--crud-color:' + color + ';">' +
                        '<i class="fas ' + crudIcons[c] + '"></i>' +
                        '<span>' + crudLabels[c] + '</span>' +
                        (isMapped && !isRead ? '<i class="fas fa-link ac-mapped-mark" title="' + AccessCenter._i18n('permMappedToRole', 'Permission mapped to role') + '"></i>' : '') +
                        '</span>' +
                        '</label>';
                }).join('');

                const extrasHtml = allExtras.length
                    ? '<div class="ac-role-card-divider"></div>' +
                      '<div class="ac-role-card-section ac-extra-section" data-expanded="false">' +
                      '<button type="button" class="ac-extra-toggle" onclick="AccessCenter.Users.toggleExtraSection(this)">' +
                      '<span class="ac-extra-toggle-label">' +
                      '<i class="fas fa-puzzle-piece"></i> ' + AccessCenter._i18n('morePerms', 'More permissions') + ' (' + allExtras.length + ')' +
                      '</span>' +
                      '<i class="fas fa-chevron-down ac-extra-toggle-arrow"></i>' +
                      '</button>' +
                      '<div class="ac-extra-group">' +
                      allExtras.map(p => {
                          const display = AccessCenter.escapeHtml(p.friendlyName || p.name);
                          const isMapped = mappedExtraIds.has(String(p.id));
                          const tooltip = AccessCenter.escapeHtml((p.name || '') + (p.description ? ' — ' + p.description : '') + (isMapped ? ' — ' + AccessCenter._i18n('mappedToRole', 'mapped to role') : ''));
                          return '<label class="ac-extra-chip' + (isMapped ? ' mapped' : '') + '" title="' + tooltip + '">' +
                              '<input type="checkbox" class="ac-extra-cb" data-role-id="' + r.id + '" data-perm-id="' + p.id + '"' + (isMapped ? ' checked' : '') +
                              ' onchange="AccessCenter.updateGuardNote(this.closest(\'.ac-role-card\'))">' +
                              '<span class="ac-extra-chip-body"><i class="fas fa-key"></i>' + display +
                              (isMapped ? '<i class="fas fa-link ac-mapped-mark" title="' + AccessCenter._i18n('permMappedToRole', 'Permission mapped to role') + '"></i>' : '') +
                              '</span></label>';
                      }).join('') +
                      '</div></div>'
                    : '';

                return '<div class="ac-role-card" data-role-id="' + r.id +
                    '" data-mapped-cruds="' + AccessCenter.escapeHtml(Array.from(mappedCruds).join(',')) + '"' +
                    ' data-mapped-extra-ids="' + AccessCenter.escapeHtml(Array.from(mappedExtraIds).join(',')) + '"' +
                    (checked ? ' data-active="true"' : '') + '>' +
                    '<label class="ac-role-card-head">' +
                    '<input type="checkbox" name="userRole" value="' + r.id + '"' + (checked ? ' checked' : '') +
                    ' onchange="AccessCenter.Users.toggleRoleCrud(this)">' +
                    '<span class="ac-role-card-icon"><i class="fas fa-user-shield"></i></span>' +
                    '<span class="ac-role-card-meta">' +
                    '<span class="ac-role-card-name">' + AccessCenter.escapeHtml(r.name) + '</span>' +
                    (r.desc ? '<span class="ac-role-card-desc">' + AccessCenter.escapeHtml(r.desc) + '</span>' : '') +
                    '</span>' +
                    '</label>' +
                    '<div class="ac-role-card-divider"></div>' +
                    '<div class="ac-role-card-section">' +
                    '<span class="ac-role-card-section-label"><i class="fas fa-key"></i> ' + AccessCenter._i18n('crudPerms', 'CRUD Permissions') + '</span>' +
                    '<div class="ac-crud-group">' + crudHtml + '</div>' +
                    '</div>' +
                    extrasHtml +
                    AccessCenter.guardNoteHtml(r) +
                    '</div>';
            }).join('');

            directRoleIds.forEach(rid => {
                const cruds = givenByRole.get(rid);
                if (!cruds) return;
                container.querySelectorAll('.ac-crud-cb[data-role-id="' + rid + '"]').forEach(cb => {
                    if (cb.dataset.crud !== 'READ') {
                        cb.checked = cruds.includes(cb.dataset.crud);
                    }
                });
                const extrasIndex = new Map();
                (self.allExtraPermsCache || []).forEach(pp => extrasIndex.set(String(pp.id), pp));
                container.querySelectorAll('.ac-extra-cb[data-role-id="' + rid + '"]').forEach(cb => {
                    const perm = extrasIndex.get(String(cb.dataset.permId));
                    if (perm) {
                        cb.checked = cruds.includes(perm.name);
                    }
                });
            });
            container.querySelectorAll('.ac-role-card').forEach(card => AccessCenter.updateGuardNote(card));
        },

        toggleRoleCrud(roleCheckbox) {
            const item = roleCheckbox.closest('.ac-role-card');
            if (!item) return;
            if (roleCheckbox.checked) {
                item.setAttribute('data-active', 'true');
                const mappedCruds = (item.dataset.mappedCruds || '').split(',').filter(Boolean);
                const mappedExtraIds = (item.dataset.mappedExtraIds || '').split(',').filter(Boolean);
                item.querySelectorAll('.ac-crud-cb').forEach(cb => {
                    if (cb.dataset.crud === 'READ') return; // READ always required
                    cb.checked = mappedCruds.includes(cb.dataset.crud);
                });
                item.querySelectorAll('.ac-extra-cb').forEach(cb => {
                    cb.checked = mappedExtraIds.includes(cb.dataset.permId);
                });
            } else {
                item.removeAttribute('data-active');
                item.querySelectorAll('.ac-crud-cb').forEach(cb => {
                    if (cb.dataset.crud !== 'READ') cb.checked = false;
                });
                item.querySelectorAll('.ac-extra-cb').forEach(cb => { cb.checked = false; });
            }
            AccessCenter.updateGuardNote(item);
        },

        toggleExtraSection(btn) {
            const section = btn.closest('.ac-extra-section');
            if (!section) return;
            const expanded = section.getAttribute('data-expanded') === 'true';
            section.setAttribute('data-expanded', expanded ? 'false' : 'true');
        },

        async saveGroups() {
            const userId = this.selectedUserId;
            if (!userId) return;
            const checkboxes = document.querySelectorAll('#ac-user-groups-grid input[name="userGroup"]:checked');
            const groupIds = Array.from(checkboxes).map(cb => cb.value);

            try {
                await AccessCenter.postJson('/contexa/admin/access-center/api/users/' + encodeURIComponent(userId) + '/groups',
                    { groupIds: groupIds });
                showToast(AccessCenter._i18n('groupAssignSaved', 'Group assignment saved.'), 'success');
                if (this.selectedUserId === userId) this.selectUser(userId);
            } catch (e) {
                showToast(AccessCenter._i18n('groupAssignFailed', 'Group assignment save failed') + ': ' + e.message, 'error');
            }
        },

        async saveRoles() {
            const userId = this.selectedUserId;
            if (!userId) return;
            const roleAssignments = [];
            document.querySelectorAll('#ac-user-roles-grid input[name="userRole"]:checked').forEach(cb => {
                const roleId = cb.value;
                const item = cb.closest('.ac-role-card');
                const cruds = [];
                const extraIds = [];
                if (item) {
                    item.querySelectorAll('.ac-crud-cb:checked').forEach(crudCb => {
                        cruds.push(crudCb.dataset.crud);
                    });
                    item.querySelectorAll('.ac-extra-cb:checked').forEach(extraCb => {
                        extraIds.push(Number(extraCb.dataset.permId));
                    });
                }
                if (!cruds.includes('READ')) cruds.push('READ');
                roleAssignments.push({ roleId: Number(roleId), crudPermissions: cruds, extraPermissionIds: extraIds });
            });

            try {
                await AccessCenter.postJson('/contexa/admin/access-center/api/users/' + encodeURIComponent(userId) + '/roles',
                    { roleAssignments: roleAssignments });
                showToast(AccessCenter._i18n('roleAssignSaved', 'Role assignment saved.'), 'success');
                if (this.selectedUserId === userId) this.selectUser(userId);
            } catch (e) {
                showToast(AccessCenter._i18n('roleAssignFailed', 'Role assignment save failed') + ': ' + e.message, 'error');
            }
        },

        renderPermissionsInline(permissions) {
        }
    },

    Groups: {
        selectedGroupId: null,
        allGroups: null,
        allRolesCache: null,
        searchKeyword: '',

        init() {
            this.loadGroups();
        },

        onSearch(keyword) {
            this.searchKeyword = keyword.trim().toLowerCase();
            this.filterAndRender();
        },

        async loadGroups() {
            const listEl = document.getElementById('ac-group-list');
            listEl.innerHTML =
                '<div class="ac-loading">' +
                '<i class="fas fa-spinner fa-spin"></i>' +
                '<p>' + AccessCenter._i18n('groupsLoading', 'Loading groups...') + '</p>' +
                '</div>';

            try {
                this.allGroups = await AccessCenter.fetchJson('/contexa/admin/access-center/api/groups');
                this.filterAndRender();
            } catch (e) {
                listEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-exclamation-triangle"></i>' +
                    '<p>' + AccessCenter._i18n('groupListLoadFailed', 'Failed to load group list.') + '</p>' +
                    '</div>';
                showToast(AccessCenter._i18n('groupListFailed', 'Group list query failed') + ': ' + e.message, 'error');
            }
        },

        filterAndRender() {
            const listEl = document.getElementById('ac-group-list');
            let groups = this.allGroups || [];
            if (this.searchKeyword) {
                groups = groups.filter(g =>
                    (g.name || '').toLowerCase().includes(this.searchKeyword) ||
                    (g.description || '').toLowerCase().includes(this.searchKeyword)
                );
            }

            if (!groups.length) {
                listEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-layer-group"></i>' +
                    '<p>' + (this.searchKeyword ? AccessCenter._i18n('noSearchResults', 'No results found.') : AccessCenter._i18n('noGroupsRegistered', 'No groups registered.')) + '</p>' +
                    '</div>';
                return;
            }

            const selectedKey = this.selectedGroupId != null ? String(this.selectedGroupId) : null;
            listEl.innerHTML = groups.map(g =>
                '<div class="ac-list-item' + (selectedKey !== null && selectedKey === String(g.id) ? ' selected' : '') + '" ' +
                'data-group-id="' + AccessCenter.escapeHtml(g.id) + '">' +
                '<div class="ac-list-item-icon group-icon"><i class="fas fa-layer-group"></i></div>' +
                '<div class="ac-list-item-info">' +
                '<div class="ac-list-item-name">' + AccessCenter.escapeHtml(g.name) + '</div>' +
                '<div class="ac-list-item-sub">' + AccessCenter.escapeHtml(g.description || '-') + '</div>' +
                '</div>' +
                (g.memberCount != null ? '<span class="ac-list-item-badge">' + g.memberCount + ' ' + AccessCenter._i18n('memberSuffix', 'members') + '</span>' : '') +
                '</div>'
            ).join('');
            listEl.querySelectorAll('.ac-list-item').forEach(item => {
                item.addEventListener('click', () => this.selectGroup(item.dataset.groupId));
            });
        },

        async selectGroup(groupId) {
            const isLast = AccessCenter.ask('groupDetail');
            const targetId = String(groupId);
            this.selectedGroupId = targetId;
            this.filterAndRender();
            const matchedCount = document.querySelectorAll('#ac-group-list .ac-list-item.selected').length;
            if (matchedCount > 1) {
                console.warn('[AccessCenter.Groups.selectGroup] multi-select detected for targetId=', targetId);
            }

            const detailEl = document.getElementById('ac-group-detail');
            detailEl.innerHTML =
                '<div class="ac-loading">' +
                '<i class="fas fa-spinner fa-spin"></i>' +
                '<p>' + AccessCenter._i18n('groupLoading', 'Loading group info...') + '</p>' +
                '</div>';
            detailEl.classList.add('active');

            try {
                const data = await AccessCenter.fetchJson(
                    '/contexa/admin/access-center/api/groups/' + encodeURIComponent(groupId) + '/detail'
                );
                if (!isLast()) return;
                this.renderGroupDetail(data, isLast);
            } catch (e) {
                if (!isLast()) return;
                detailEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-exclamation-triangle"></i>' +
                    '<p>' + AccessCenter._i18n('groupLoadFailed', 'Failed to load group info.') + '</p>' +
                    '</div>';
                showToast(AccessCenter._i18n('groupDetailFailed', 'Group detail query failed') + ': ' + e.message, 'error');
            }
        },

        async renderGroupDetail(data, isLast) {
            const detailEl = document.getElementById('ac-group-detail');

            let html =
                '<div class="ac-detail-header">' +
                '<div class="ac-detail-avatar group-avatar"><i class="fas fa-layer-group"></i></div>' +
                '<div class="ac-detail-title">' +
                '<div class="ac-detail-name">' + AccessCenter.escapeHtml(data.name) + '</div>' +
                '<div class="ac-detail-desc">' + AccessCenter.escapeHtml(data.description || '-') + '</div>' +
                '</div>' +
                '</div>';

            html += '<div class="ac-detail-body">';

            html +=
                '<div class="ac-section-header">' +
                '<h4>' + AccessCenter._i18n('sectionRoleAssign', 'Role Assignment') + '</h4>' +
                '<button type="button" id="ac-group-roles-save" class="ac-btn-save" disabled onclick="AccessCenter.Groups.saveGroupRoles()">' +
                '<i class="fas fa-save"></i> ' + AccessCenter._i18n('btnSave', 'Save') + '</button>' +
                '</div>';
            html += '<div id="ac-group-roles-grid" class="ac-checkbox-grid">';
            html += '<div class="ac-spinner"><i class="fas fa-spinner fa-spin"></i> ' + AccessCenter._i18n('rolesLoading', 'Loading roles...') + '</div>';
            html += '</div>';

            if (data.members && data.members.length) {
                html += '<div style="margin-top:1.5rem;">';
                html += '<div class="ac-section-header"><h4>' + AccessCenter._i18n('memberUsers', 'Member users') + ' (' + data.members.length + ' ' + AccessCenter._i18n('memberSuffix', 'members') + ')</h4></div>';
                html += '<div class="ac-assigned-users">';
                html += data.members.map(m =>
                    '<div class="ac-assigned-user">' +
                    '<div class="ac-assigned-user-icon"><i class="fas fa-user"></i></div>' +
                    '<div>' +
                    '<div class="ac-assigned-user-name">' + AccessCenter.escapeHtml(m.name || m.username) + '</div>' +
                    '<div class="ac-assigned-user-sub">' + AccessCenter.escapeHtml(m.username) + '</div>' +
                    '</div>' +
                    '</div>'
                ).join('');
                html += '</div></div>';
            }

            html += '</div>';
            detailEl.innerHTML = html;

            try {
                const groupRoleIds = (data.roles || []).map(r => String(r.id));
                const given = AccessCenter.givenPermissions('groups', this.selectedGroupId, groupRoleIds);
                given.catch(() => {}); // told below, once the roles are there too
                const [roles, allPerms] = await Promise.all([
                    AccessCenter.fetchJson('/contexa/admin/access-center/api/all-roles'),
                    AccessCenter.fetchJson('/contexa/admin/access-center/api/all-permissions')
                ]);
                const givenByRole = await given;
                if (!isLast()) return;
                this.allRolesCache = roles || [];
                const crudNames = new Set(['READ', 'WRITE', 'UPDATE', 'DELETE']);
                this.allExtraPermsCache = (allPerms || []).filter(p => !crudNames.has(p.name));

                const gridEl = document.getElementById('ac-group-roles-grid');
                const allRoles = this.allRolesCache;
                const allExtras = this.allExtraPermsCache;

                if (!allRoles.length) {
                    gridEl.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-user-shield"></i><p>' + AccessCenter._i18n('noRolesRegistered', 'No roles registered.') + '</p></div>';
                } else {
                    var self = this;
                    const allCruds = ['READ', 'WRITE', 'UPDATE', 'DELETE'];
                    const crudLabels = { READ: 'Read', WRITE: 'Write', UPDATE: 'Update', DELETE: 'Delete' };
                    const crudIcons = { READ: 'fa-eye', WRITE: 'fa-plus', UPDATE: 'fa-pen', DELETE: 'fa-trash' };
                    const crudColors = { READ: '#4ade80', WRITE: '#60a5fa', UPDATE: '#fbbf24', DELETE: '#f87171' };

                    gridEl.innerHTML = allRoles.map(r => {
                        const checked = groupRoleIds.includes(String(r.id));
                        const mappedCruds = new Set(r.crudPermissions || []);
                        const mappedExtraIds = new Set((r.extraPermissions || []).map(p => String(p.id)));

                        const crudHtml = allCruds.map(c => {
                            const isRead = c === 'READ';
                            const color = crudColors[c];
                            const isMapped = mappedCruds.has(c);
                            return '<label class="ac-crud-chip' + (isMapped && !isRead ? ' mapped' : '') + '" data-crud="' + c + '" title="' + c + (isMapped && !isRead ? ' — ' + AccessCenter._i18n('mappedToRole', 'mapped to role') : '') + '">' +
                                '<input type="checkbox" class="ac-grp-crud-cb" data-role-id="' + r.id + '" data-crud="' + c + '"' +
                                (isRead ? ' checked disabled' : (isMapped ? ' checked' : '')) +
                                '>' +
                                '<span class="ac-crud-chip-body" style="--crud-color:' + color + ';">' +
                                '<i class="fas ' + crudIcons[c] + '"></i>' +
                                '<span>' + crudLabels[c] + '</span>' +
                                (isMapped && !isRead ? '<i class="fas fa-link ac-mapped-mark" title="' + AccessCenter._i18n('permMappedToRole', 'Permission mapped to role') + '"></i>' : '') +
                                '</span>' +
                                '</label>';
                        }).join('');

                        const extrasHtml = allExtras.length
                            ? '<div class="ac-role-card-divider"></div>' +
                              '<div class="ac-role-card-section ac-extra-section" data-expanded="false">' +
                              '<button type="button" class="ac-extra-toggle" onclick="AccessCenter.Groups.toggleExtraSection(this)">' +
                              '<span class="ac-extra-toggle-label">' +
                              '<i class="fas fa-puzzle-piece"></i> ' + AccessCenter._i18n('morePerms', 'More permissions') + ' (' + allExtras.length + ')' +
                              '</span>' +
                              '<i class="fas fa-chevron-down ac-extra-toggle-arrow"></i>' +
                              '</button>' +
                              '<div class="ac-extra-group">' +
                              allExtras.map(p => {
                                  const display = AccessCenter.escapeHtml(p.friendlyName || p.name);
                                  const isMapped = mappedExtraIds.has(String(p.id));
                                  const tooltip = AccessCenter.escapeHtml((p.name || '') + (p.description ? ' — ' + p.description : '') + (isMapped ? ' — ' + AccessCenter._i18n('mappedToRole', 'mapped to role') : ''));
                                  return '<label class="ac-extra-chip' + (isMapped ? ' mapped' : '') + '" title="' + tooltip + '">' +
                                      '<input type="checkbox" class="ac-grp-extra-cb" data-role-id="' + r.id + '" data-perm-id="' + p.id + '"' + (isMapped ? ' checked' : '') +
                                      ' onchange="AccessCenter.updateGuardNote(this.closest(\'.ac-role-card\'))">' +
                                      '<span class="ac-extra-chip-body"><i class="fas fa-key"></i>' + display +
                                      (isMapped ? '<i class="fas fa-link ac-mapped-mark" title="' + AccessCenter._i18n('permMappedToRole', 'Permission mapped to role') + '"></i>' : '') +
                                      '</span></label>';
                              }).join('') +
                              '</div></div>'
                            : '';

                        return '<div class="ac-role-card" data-role-id="' + r.id +
                            '" data-mapped-cruds="' + AccessCenter.escapeHtml(Array.from(mappedCruds).join(',')) + '"' +
                            ' data-mapped-extra-ids="' + AccessCenter.escapeHtml(Array.from(mappedExtraIds).join(',')) + '"' +
                            (checked ? ' data-active="true"' : '') + '>' +
                            '<label class="ac-role-card-head">' +
                            '<input type="checkbox" name="groupRole" value="' + r.id + '"' + (checked ? ' checked' : '') +
                            ' onchange="AccessCenter.Groups.toggleRoleCrud(this)">' +
                            '<span class="ac-role-card-icon"><i class="fas fa-user-shield"></i></span>' +
                            '<span class="ac-role-card-meta">' +
                            '<span class="ac-role-card-name">' + AccessCenter.escapeHtml(r.name) + '</span>' +
                            (r.desc ? '<span class="ac-role-card-desc">' + AccessCenter.escapeHtml(r.desc) + '</span>' : '') +
                            '</span>' +
                            '</label>' +
                            '<div class="ac-role-card-divider"></div>' +
                            '<div class="ac-role-card-section">' +
                            '<span class="ac-role-card-section-label"><i class="fas fa-key"></i> ' + AccessCenter._i18n('crudPerms', 'CRUD Permissions') + '</span>' +
                            '<div class="ac-crud-group">' + crudHtml + '</div>' +
                            '</div>' +
                            extrasHtml +
                            AccessCenter.guardNoteHtml(r) +
                            '</div>';
                    }).join('');

                    const extrasIndex = new Map();
                    (self.allExtraPermsCache || []).forEach(pp => extrasIndex.set(String(pp.id), pp));
                    groupRoleIds.forEach(rid => {
                        const cruds = givenByRole.get(rid);
                        if (!cruds) return;
                        gridEl.querySelectorAll('.ac-grp-crud-cb[data-role-id="' + rid + '"]').forEach(cb => {
                            if (cb.dataset.crud !== 'READ') cb.checked = cruds.includes(cb.dataset.crud);
                        });
                        gridEl.querySelectorAll('.ac-grp-extra-cb[data-role-id="' + rid + '"]').forEach(cb => {
                            const perm = extrasIndex.get(String(cb.dataset.permId));
                            if (perm) cb.checked = cruds.includes(perm.name);
                        });
                    });
                    gridEl.querySelectorAll('.ac-role-card').forEach(card => AccessCenter.updateGuardNote(card));
                }
                AccessCenter.setSaveEnabled('ac-group-roles-save', true);
            } catch (e) {
                if (!isLast()) return;
                const gridEl = document.getElementById('ac-group-roles-grid');
                if (gridEl) gridEl.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-exclamation-triangle"></i><p>' + AccessCenter._i18n('rolesLoadFailed', 'Failed to load roles.') + '</p></div>';
            }
        },

        toggleRoleCrud(roleCheckbox) {
            const item = roleCheckbox.closest('.ac-role-card');
            if (!item) return;
            if (roleCheckbox.checked) {
                item.setAttribute('data-active', 'true');
                item.querySelectorAll('.ac-grp-crud-cb').forEach(cb => {
                    if (cb.dataset.crud !== 'READ') cb.checked = false;
                });
                item.querySelectorAll('.ac-grp-extra-cb').forEach(cb => { cb.checked = false; });
            } else {
                item.removeAttribute('data-active');
                item.querySelectorAll('.ac-grp-crud-cb').forEach(cb => {
                    if (cb.dataset.crud !== 'READ') cb.checked = false;
                });
                item.querySelectorAll('.ac-grp-extra-cb').forEach(cb => { cb.checked = false; });
            }
            AccessCenter.updateGuardNote(item);
        },

        toggleExtraSection(btn) {
            const section = btn.closest('.ac-extra-section');
            if (!section) return;
            const expanded = section.getAttribute('data-expanded') === 'true';
            section.setAttribute('data-expanded', expanded ? 'false' : 'true');
        },

        async saveGroupRoles() {
            const groupId = this.selectedGroupId;
            if (!groupId) return;
            const roleAssignments = [];
            document.querySelectorAll('#ac-group-roles-grid input[name="groupRole"]:checked').forEach(cb => {
                const roleId = cb.value;
                const item = cb.closest('.ac-role-card');
                const cruds = [];
                const extraIds = [];
                if (item) {
                    item.querySelectorAll('.ac-grp-crud-cb:checked').forEach(crudCb => {
                        cruds.push(crudCb.dataset.crud);
                    });
                    item.querySelectorAll('.ac-grp-extra-cb:checked').forEach(extraCb => {
                        extraIds.push(Number(extraCb.dataset.permId));
                    });
                }
                if (!cruds.includes('READ')) cruds.push('READ');
                roleAssignments.push({ roleId: Number(roleId), crudPermissions: cruds, extraPermissionIds: extraIds });
            });

            try {
                await AccessCenter.postJson('/contexa/admin/access-center/api/groups/' + encodeURIComponent(groupId) + '/roles',
                    { roleAssignments: roleAssignments });
                showToast(AccessCenter._i18n('groupRoleSaved', 'Group role saved.'), 'success');
                if (this.selectedGroupId === groupId) this.selectGroup(groupId);
            } catch (e) {
                showToast(AccessCenter._i18n('groupRoleFailed', 'Group role save failed') + ': ' + e.message, 'error');
            }
        }
    },

    Roles: {
        selectedRoleId: null,
        allRoles: null,
        allPermsCache: null,
        searchKeyword: '',
        // The ids of the permissions chosen for the role, whatever the search of the grid shows of them.
        _permIds: null,
        _roleName: '',

        init() {
            this.loadRoles();
        },

        onSearch(keyword) {
            this.searchKeyword = keyword.trim().toLowerCase();
            this.filterAndRender();
        },

        async loadRoles() {
            const listEl = document.getElementById('ac-role-list');
            listEl.innerHTML =
                '<div class="ac-loading">' +
                '<i class="fas fa-spinner fa-spin"></i>' +
                '<p>' + AccessCenter._i18n('rolesLoading', 'Loading roles...') + '</p>' +
                '</div>';

            try {
                this.allRoles = await AccessCenter.fetchJson('/contexa/admin/access-center/api/roles');
                this.filterAndRender();
            } catch (e) {
                listEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-exclamation-triangle"></i>' +
                    '<p>' + AccessCenter._i18n('roleListLoadFailed', 'Failed to load role list.') + '</p>' +
                    '</div>';
                showToast(AccessCenter._i18n('roleListFailed', 'Role list query failed') + ': ' + e.message, 'error');
            }
        },

        filterAndRender() {
            const listEl = document.getElementById('ac-role-list');
            let roles = this.allRoles || [];
            if (this.searchKeyword) {
                roles = roles.filter(r =>
                    (r.name || '').toLowerCase().includes(this.searchKeyword) ||
                    (r.desc || '').toLowerCase().includes(this.searchKeyword)
                );
            }

            if (!roles.length) {
                listEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-user-shield"></i>' +
                    '<p>' + (this.searchKeyword ? AccessCenter._i18n('noSearchResults', 'No results found.') : AccessCenter._i18n('noRolesRegistered', 'No roles registered.')) + '</p>' +
                    '</div>';
                return;
            }

            const selectedKey = this.selectedRoleId != null ? String(this.selectedRoleId) : null;
            listEl.innerHTML = roles.map(r =>
                '<div class="ac-list-item' + (selectedKey !== null && selectedKey === String(r.id) ? ' selected' : '') + '" ' +
                'data-role-id="' + AccessCenter.escapeHtml(r.id) + '">' +
                '<div class="ac-list-item-icon role-icon"><i class="fas fa-user-shield"></i></div>' +
                '<div class="ac-list-item-info">' +
                '<div class="ac-list-item-name">' + AccessCenter.escapeHtml(r.name) + '</div>' +
                '<div class="ac-list-item-sub">' + AccessCenter.escapeHtml(r.desc || '-') + '</div>' +
                '</div>' +
                (r.permCount != null ? '<span class="ac-list-item-badge">' + r.permCount + ' ' + AccessCenter._i18n('permCountSuffix', 'permissions') + '</span>' : '') +
                '</div>'
            ).join('');
            listEl.querySelectorAll('.ac-list-item').forEach(item => {
                item.addEventListener('click', () => this.selectRole(item.dataset.roleId));
            });
        },

        async selectRole(roleId) {
            const isLast = AccessCenter.ask('roleDetail');
            const targetId = String(roleId);
            this.selectedRoleId = targetId;
            this._permIds = null;
            this.filterAndRender();
            const matchedCount = document.querySelectorAll('#ac-role-list .ac-list-item.selected').length;
            if (matchedCount > 1) {
                console.warn('[AccessCenter.Roles.selectRole] multi-select detected for targetId=', targetId);
            }

            const detailEl = document.getElementById('ac-role-detail');
            detailEl.innerHTML =
                '<div class="ac-loading">' +
                '<i class="fas fa-spinner fa-spin"></i>' +
                '<p>' + AccessCenter._i18n('roleLoading', 'Loading role info...') + '</p>' +
                '</div>';
            detailEl.classList.add('active');

            try {
                const data = await AccessCenter.fetchJson(
                    '/contexa/admin/access-center/api/roles/' + encodeURIComponent(roleId) + '/detail'
                );
                if (!isLast()) return;
                this.renderRoleDetail(data, isLast);
            } catch (e) {
                if (!isLast()) return;
                detailEl.innerHTML =
                    '<div class="ac-empty">' +
                    '<i class="fas fa-exclamation-triangle"></i>' +
                    '<p>' + AccessCenter._i18n('roleLoadFailed', 'Failed to load role info.') + '</p>' +
                    '</div>';
                showToast(AccessCenter._i18n('roleDetailFailed', 'Role detail query failed') + ': ' + e.message, 'error');
            }
        },

        async renderRoleDetail(data, isLast) {
            const detailEl = document.getElementById('ac-role-detail');
            this._roleName = data.name || '';

            let html =
                '<div class="ac-detail-header">' +
                '<div class="ac-detail-avatar role-avatar"><i class="fas fa-user-shield"></i></div>' +
                '<div class="ac-detail-title">' +
                '<div class="ac-detail-name">' + AccessCenter.escapeHtml(data.name) + '</div>' +
                '<div class="ac-detail-desc">' + AccessCenter.escapeHtml(data.desc || '-') + '</div>' +
                '</div>' +
                '</div>';

            html += '<div class="ac-detail-body">';

            html +=
                '<div class="ac-section-header">' +
                '<div class="ac-section-header-text">' +
                '<h4>' + AccessCenter._i18n('sectionPermAssign', 'Permission Assignment') + '</h4>' +
                '<span class="ac-section-hint"><i class="fas fa-info-circle"></i> ' + AccessCenter._i18n('permAssignHint', 'Checked permissions are included by default when assigning the role to users.') + '</span>' +
                '<span class="ac-section-hint"><i class="fas fa-info-circle"></i> ' + AccessCenter.escapeHtml(AccessCenter._i18n('roleGuardHint', 'The automatic policy of the role opens every resource the checked permissions guard together. Leaving a permission out for one user or group does not close its resource while another permission of the role is given.')) + '</span>' +
                '</div>' +
                '<button type="button" id="ac-role-perms-save" class="ac-btn-save" disabled onclick="AccessCenter.Roles.saveRolePermissions()">' +
                '<i class="fas fa-save"></i> ' + AccessCenter._i18n('btnSave', 'Save') + '</button>' +
                '</div>';
            html += '<div class="ac-search-box" style="padding:0;border-bottom:none;margin-bottom:0.75rem;">' +
                '<i class="fas fa-search ac-search-icon"></i>' +
                '<input type="text" class="ac-search-input" id="ac-role-perm-search" placeholder="' + AccessCenter._i18n('searchPermsPlaceholder', 'Search permissions...') + '" ' +
                'oninput="AccessCenter.Roles.filterPermissions(this.value); AccessCenter.toggleClearBtn(this)">' +
                '<i class="fas fa-times ac-search-clear" onclick="AccessCenter.clearSearch(this)" style="display:none;"></i>' +
                '</div>';
            html += '<div id="ac-role-perms-grid" class="ac-checkbox-grid">';
            html += '<div class="ac-spinner"><i class="fas fa-spinner fa-spin"></i> ' + AccessCenter._i18n('permsLoading', 'Loading permissions...') + '</div>';
            html += '</div>';

            if (data.directUsers && data.directUsers.length) {
                html += '<div style="margin-top:1.5rem;">';
                html += '<div class="ac-section-header"><h4>' + AccessCenter._i18n('directUsers', 'Direct users') + ' (' + data.directUsers.length + ' ' + AccessCenter._i18n('memberSuffix', 'members') + ')</h4></div>';
                html += '<div class="ac-assigned-users">';
                html += data.directUsers.map(u =>
                    '<div class="ac-assigned-user">' +
                    '<div class="ac-assigned-user-icon"><i class="fas fa-user"></i></div>' +
                    '<div>' +
                    '<div class="ac-assigned-user-name">' + AccessCenter.escapeHtml(u.name || u.username) + '</div>' +
                    '<div class="ac-assigned-user-sub">' + AccessCenter.escapeHtml(u.username) + '</div>' +
                    '</div>' +
                    '</div>'
                ).join('');
                html += '</div></div>';
            }

            html += '</div>';
            detailEl.innerHTML = html;

            try {
                if (!this.allPermsCache) {
                    this.allPermsCache = await AccessCenter.fetchJson('/contexa/admin/access-center/api/all-permissions');
                }
                if (!isLast()) return;
                const rolePermIds = (data.permissions || []).map(p => String(p.id));
                const gridEl = document.getElementById('ac-role-perms-grid');
                const allPerms = this.allPermsCache || [];

                if (!allPerms.length) {
                    gridEl.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-key"></i><p>' + AccessCenter._i18n('noPermsRegistered', 'No permissions registered.') + '</p></div>';
                } else {
                    this._permIds = new Set(rolePermIds);
                    allPerms.filter(p => p.name === 'READ').forEach(p => this._permIds.add(String(p.id)));
                    this._renderPermGrid(allPerms, gridEl, '');
                    AccessCenter.setSaveEnabled('ac-role-perms-save', true);
                }
            } catch (e) {
                if (!isLast()) return;
                const gridEl = document.getElementById('ac-role-perms-grid');
                if (gridEl) gridEl.innerHTML = '<div class="ac-empty" style="min-height:100px;"><i class="fas fa-exclamation-triangle"></i><p>' + AccessCenter._i18n('permsLoadFailed', 'Failed to load permissions.') + '</p></div>';
            }
        },

        _renderPermGrid(allPerms, gridEl, keyword) {
            let filtered = allPerms.slice();
            if (keyword) {
                const kw = keyword.toLowerCase();
                filtered = allPerms.filter(p =>
                    (p.friendlyName || '').toLowerCase().includes(kw) ||
                    (p.name || '').toLowerCase().includes(kw) ||
                    (p.description || '').toLowerCase().includes(kw)
                );
            }
            if (!filtered.length) {
                gridEl.innerHTML = '<div class="ac-empty" style="min-height:80px;"><i class="fas fa-search"></i><p>' + AccessCenter._i18n('noSearchResults', 'No results found.') + '</p></div>';
                return;
            }
            filtered.sort((a, b) => {
                const aC = this._permIds.has(String(a.id)) ? 0 : 1;
                const bC = this._permIds.has(String(b.id)) ? 0 : 1;
                return aC - bC;
            });
            gridEl.innerHTML = filtered.map(p => {
                const isReadPerm = p.name === 'READ';
                const checked = isReadPerm || this._permIds.has(String(p.id));
                const displayName = AccessCenter.escapeHtml(p.friendlyName || p.name);
                const baseTooltip = (p.name || '') + (p.description ? ' - ' + p.description : '');
                const tooltip = AccessCenter.escapeHtml(isReadPerm ? baseTooltip + ' (' + AccessCenter._i18n('requiredPermNote', 'Required permission - cannot be changed') + ')' : baseTooltip);
                return '<label class="ac-checkbox-item' + (checked ? ' checked' : '') + (isReadPerm ? ' required' : '') + '" title="' + tooltip + '">' +
                    '<input type="checkbox" name="rolePerm" value="' + AccessCenter.escapeHtml(p.id) + '"' +
                    (checked ? ' checked' : '') + (isReadPerm ? ' disabled' : '') +
                    ' onchange="AccessCenter.Roles.togglePermission(this)">' +
                    '<div class="ac-checkbox-label-wrap"><div class="ac-checkbox-label-name">' + displayName +
                    (isReadPerm ? ' <span class="ac-required-badge">' + AccessCenter._i18n('labelRequired', 'Required') + '</span>' : '') +
                    '</div></div></label>';
            }).join('');
        },

        togglePermission(checkbox) {
            checkbox.parentElement.classList.toggle('checked', checkbox.checked);
            if (!this._permIds) return;
            if (checkbox.checked) this._permIds.add(checkbox.value);
            else this._permIds.delete(checkbox.value);
        },

        filterPermissions(keyword) {
            const gridEl = document.getElementById('ac-role-perms-grid');
            if (!gridEl || !this.allPermsCache || !this._permIds) return;
            this._renderPermGrid(this.allPermsCache, gridEl, keyword);
        },

        async saveRolePermissions() {
            if (!this.selectedRoleId || !this._permIds) return;
            const roleId = this.selectedRoleId;
            const permissions = { permissionIds: Array.from(this._permIds) };
            const url = '/contexa/admin/access-center/api/roles/' + encodeURIComponent(roleId) + '/permissions';

            AccessCenter.setSaveEnabled('ac-role-perms-save', false);
            try {
                const change = await AccessCenter.postJson(url + '/check', permissions);
                const opened = (change && change.openedTargets) || [];
                if (opened.length && !(await AccessCenter.confirmOpenedTargets(this._roleName, opened))) return;
                const saved = await AccessCenter.postJson(url, permissions);
                showToast(AccessCenter._i18n('rolePermSaved', 'Role permissions saved.'), 'success');
                if (saved && saved.blockingPolicies && saved.blockingPolicies.length) {
                    showToast(AccessCenter._i18n('rolePolicyBlocked', 'The automatic policy of the role was not written because it conflicts with: {0}')
                        .replace('{0}', saved.blockingPolicies.join(', ')), 'warning', 10000);
                }
                if (saved && saved.policyRefusal) {
                    showToast(AccessCenter._i18n('rolePolicyRefused', 'The automatic policy of the role was not written: {0}')
                        .replace('{0}', () => saved.policyRefusal), 'warning', 10000);
                }
                if (saved && saved.openedTargets && saved.openedTargets.length) {
                    showToast(AccessCenter._i18n('openedSaved', 'No policy guards these any more, so they are open to every signed-in user: {0}')
                        .replace('{0}', () => AccessCenter.shortened(saved.openedTargets)), 'warning', 10000);
                }
                if (this.selectedRoleId === roleId) this.selectRole(roleId);
            } catch (e) {
                showToast(AccessCenter._i18n('rolePermFailed', 'Role permissions save failed') + ': ' + e.message, 'error');
            } finally {
                // A role chosen meanwhile, or read again after the save, switches its button on once it is drawn.
                if (this.selectedRoleId === roleId && this._permIds) AccessCenter.setSaveEnabled('ac-role-perms-save', true);
            }
        }
    }
};

document.addEventListener('DOMContentLoaded', () => {
    const activeContent = document.querySelector('.ac-tab-content.active');
    if (activeContent) {
        const tabId = activeContent.id.replace('ac-tab-', '');
        AccessCenter.activeTab = tabId;
        if (tabId === 'users') AccessCenter.Users.init();
        else if (tabId === 'groups') AccessCenter.Groups.init();
        else if (tabId === 'roles') AccessCenter.Roles.init();
    } else {
        AccessCenter.switchTab('users');
    }
});
