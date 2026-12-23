/*
 * Copyright 2026 The Contexa Project
 *
 * The Contexa Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.contexa.contexaiam.admin.web.menu.service;

import java.util.Objects;

import io.contexa.contexacommon.entity.AdminMenu;
import io.contexa.contexacommon.entity.AdminMenuRole;
import io.contexa.contexacommon.repository.AdminMenuRepository;
import io.contexa.contexaiam.admin.web.menu.dto.AdminMenuIcon;
import io.contexa.contexaiam.admin.web.menu.dto.AdminMenuUrl;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;

public class AdminMenuService {

    /**
     * The Zero Trust console's screens under the Zero Trust group, then the user bridge status, as
     * [name, url, data page].
     */
    static final List<String[]> ZERO_TRUST_MENUS = List.of(
            new String[] {"menu.zerotrust.overview", "/contexa/admin/zero-trust", "zero-trust-overview"},
            new String[] {"menu.zerotrust.impact", "/contexa/admin/zero-trust/impact", "zero-trust-impact"},
            new String[] {"menu.zerotrust.trust", "/contexa/admin/zero-trust/trust", "zero-trust-trust"},
            new String[] {"menu.zerotrust.decisions", "/contexa/admin/zero-trust/decisions", "zero-trust-decisions"},
            new String[] {"menu.zerotrust.adoption", "/contexa/admin/zero-trust/adoption", "zero-trust-adoption"},
            new String[] {"menu.zerotrust.operations", "/contexa/admin/zero-trust/operations", "zero-trust-operations"},
            new String[] {"menu.zerotrust.bridge", "/contexa/admin/zero-trust/bridge", "zero-trust-bridge"});

    /**
     * The menus of the enterprise edition and of the SaaS, each group ahead of what lies under it. The seed
     * (data-menu.sql) holds the core menus only and runs first, so these are added beside it, where they are switched on.
     */
    static final List<EditionMenu> EDITION_MENUS = List.of(
            new EditionMenu("ENTERPRISE", "menu.nav.enterprise", null, null, 9, "enterprise"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.zerotrust", "/contexa/admin/enterprise/zerotrust", "security", 6, "enterprise-zerotrust"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.incidents", "/contexa/admin/enterprise/incidents", "security", 7, "enterprise-incidents"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.home", "/contexa/admin/enterprise", "enterprise", 1, "enterprise-home"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.approvals", "/contexa/admin/enterprise/approvals", "enterprise", 2, "enterprise-approvals"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.mcp", "/contexa/admin/enterprise/mcp", "enterprise", 3, "enterprise-mcp"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.permits", "/contexa/admin/enterprise/permits", "enterprise", 4, "enterprise-permits"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.executions", "/contexa/admin/enterprise/executions", "enterprise", 5, "enterprise-executions"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.playbooks", "/contexa/admin/enterprise/playbooks", "enterprise", 6, "enterprise-playbooks"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.metrics", "/contexa/admin/enterprise/metrics", "enterprise", 7, "enterprise-metrics"),
            new EditionMenu("ENTERPRISE", "menu.enterprise.integration", "/contexa/admin/enterprise/integration", "enterprise", 8, "enterprise-integration"),
            new EditionMenu("SAAS", "menu.nav.saas", null, null, 10, "saas"),
            new EditionMenu("SAAS", "menu.saas.tenants", "/contexa/admin/saas/tenants", "saas", 1, "saas-platform-tenants"),
            new EditionMenu("SAAS", "menu.saas.billing", "/contexa/admin/saas/billing", "saas", 2, "saas-platform-billing"),
            new EditionMenu("SAAS", "menu.saas.dedicated", "/contexa/admin/saas/dedicated", "saas", 3, "saas-platform-dedicated"),
            new EditionMenu("SAAS", "menu.saas.release.governance", "/contexa/admin/saas/release-governance", "saas", 4, "saas-release-governance"),
            new EditionMenu("SAAS", "menu.saas.tenant.workspace", "/contexa/admin/saas/tenant/workspace", "saas", 5, "saas-tenant-workspace"),
            new EditionMenu("SAAS", "menu.saas.learning", "/contexa/admin/saas/learning/overview", "saas", 6, "saas-learning-overview"));

    /** A menu of an edition; the group is the data page of the menu it lies under, null for a group itself. */
    record EditionMenu(String type, String name, String url, String group, int order, String dataPage) {
    }

    private final AdminMenuRepository menuRepository;
    private final AdminMenuQueryCache menuQueryCache;
    private final boolean enterpriseEnabled;
    private final boolean saasEnabled;
    private volatile Runnable menusChanged = () -> { };
    private volatile Predicate<String> screenHere = dataPage -> true;

    public AdminMenuService(AdminMenuRepository menuRepository,
                            AdminMenuQueryCache menuQueryCache,
                            boolean enterpriseEnabled,
                            boolean saasEnabled) {
        this.menuRepository = menuRepository;
        this.menuQueryCache = menuQueryCache;
        this.enterpriseEnabled = enterpriseEnabled;
        this.saasEnabled = saasEnabled;
    }

    /**
     * Sets what runs once a change of the menus made here is committed, as the announcement to the other nodes: each
     * node keeps the menus in its own cache.
     */
    public void onMenusChanged(Runnable hook) {
        this.menusChanged = hook != null ? hook : () -> { };
    }

    /**
     * Sets which menus, by their data page, have their screen in this application. The others are shown nowhere, as they
     * would open an address that answers nothing.
     */
    public void showMenusWithScreen(Predicate<String> screenHere) {
        this.screenHere = screenHere != null ? screenHere : dataPage -> true;
    }

    /**
     * Drops the cached menus once more when the change is committed (a request in between reads what is not yet
     * committed), then announces the change to the other nodes.
     */
    private void menusChangedHere() {
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    menuQueryCache.invalidate();
                    menusChanged.run();
                }
            });
        } else {
            menusChanged.run();
        }
    }

    /**
     * Initialize the core menus if the table is empty, and add the menus of the editions that are switched on and not there yet.
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public void initializeDefaultMenusIfEmpty() {
        if (menuRepository.count() == 0) {
            Long dashId = createMenu("menu.dashboard", "/contexa/admin/dashboard", svgHome(), null, 1, "CORE", "dashboard");
            Long policyId = createMenu("menu.nav.policy", null, svgShield(), null, 2, "CORE", "policy");
            Long accessId = createMenu("menu.nav.access", null, svgKey(), null, 3, "CORE", "access");
            Long iamId = createMenu("menu.nav.iam", null, svgPeople(), null, 4, "CORE", "iam");
            Long securityId = createMenu("menu.nav.security", null, svgEye(), null, 5, "CORE", "security");
            Long agentsId = createMenu("menu.nav.agents", null, svgAgents(), null, 6, "CORE", "agents");
            Long aiMonitorId = createMenu("menu.nav.aiMonitor", null, svgAiMonitor(), null, 7, "CORE", "ai-monitor");

            createMenu("menu.policy.center", "/contexa/admin/policy-center", "", policyId, 1, "CORE", "policy-center");
            createMenu("menu.access.center", "/contexa/admin/access-center", "", accessId, 1, "CORE", "access-center");
            createMenu("menu.iam.users", "/contexa/admin/users", "", iamId, 1, "CORE", "users");
            createMenu("menu.iam.groups", "/contexa/admin/groups", "", iamId, 2, "CORE", "groups");
            createMenu("menu.iam.roles", "/contexa/admin/roles", "", iamId, 3, "CORE", "roles");
            createMenu("menu.iam.permissions", "/contexa/admin/permissions", "", iamId, 4, "CORE", "permissions");
            createMenu("menu.iam.role.hierarchies", "/contexa/admin/role-hierarchies", "", iamId, 5, "CORE", "role-hierarchies");
            createMenu("menu.iam.password.policy", "/contexa/admin/password-policy", "", iamId, 6, "CORE", "password-policy");
            createMenu("menu.iam.system.settings", "/contexa/admin/system-settings", "", iamId, 7, "CORE", "system-settings");
            createMenu("menu.iam.menu.management", "/contexa/admin/menu-management", "", iamId, 8, "CORE", "menu-management");
            createMenu("menu.security.events", "/contexa/admin/security-monitor", "", securityId, 1, "CORE", "security-monitor");
            createMenu("menu.zerotrust.blacklist", "/contexa/admin/blacklist", "", securityId, 2, "CORE", "blacklist");
            createMenu("menu.security.sessions", "/contexa/admin/session-management", "", securityId, 3, "CORE", "session-management");
            createMenu("menu.security.ip", "/contexa/admin/ip-management", "", securityId, 4, "CORE", "ip-management");
            createMenu("menu.security.company.records", "/contexa/admin/company-records", "", securityId, 5, "CORE", "company-records");
            createMenu("menu.agents.list", "/contexa/admin/agents", "", agentsId, 1, "CORE", "agents-list");
            for (int i = 0; i < ZERO_TRUST_MENUS.size(); i++) {
                String[] menu = ZERO_TRUST_MENUS.get(i);
                createMenu(menu[0], menu[1], "", aiMonitorId, i + 1, "CORE", menu[2]);
            }
        }

        deduplicateMenusByDataPage();
        ensureAiMonitorMenus();
        ensureEditionMenus();
    }

    private void deduplicateMenusByDataPage() {
        List<String> duplicatedDataPages = menuRepository.findDuplicatedDataPages();
        if (duplicatedDataPages.isEmpty()) {
            return;
        }

        for (String dataPage : duplicatedDataPages) {
            List<AdminMenu> menus = menuRepository.findAllByDataPageOrderByIdAsc(dataPage);
            if (menus.size() <= 1) {
                continue;
            }

            AdminMenu canonical = menus.stream()
                    .min(Comparator.comparing(AdminMenu::getId))
                    .orElseThrow();
            Set<String> canonicalRoles = canonical.getRoles().stream()
                    .map(AdminMenuRole::getRoleName)
                    .collect(Collectors.toSet());

            for (AdminMenu duplicate : menus) {
                if (Objects.equals(duplicate.getId(), canonical.getId())) {
                    continue;
                }

                menuRepository.reassignChildren(duplicate.getId(), canonical.getId());
                duplicate.getRoles().stream()
                        .map(AdminMenuRole::getRoleName)
                        .filter(canonicalRoles::add)
                        .forEach(canonical::addRole);
                menuRepository.deleteById(duplicate.getId());
            }

            menuRepository.save(canonical);
        }

        menuQueryCache.invalidate();
    }

    private void ensureEditionMenus() {
        EDITION_MENUS.stream().filter(menu -> isMenuTypeAllowed(menu.type())).forEach(this::ensureEditionMenu);
    }

    /**
     * Adds the menu when it is not there. One that is there gets its present name, address and place in the tree; its order
     * and whether it is on stay as the administrators left them.
     */
    private void ensureEditionMenu(EditionMenu menu) {
        Long parentId = null;
        if (menu.group() != null) {
            parentId = storedMenu(menu.group()).map(AdminMenu::getId).orElse(null);
            if (parentId == null) {
                return;
            }
        }
        String icon = "enterprise".equals(menu.dataPage()) ? svgBuilding() : "saas".equals(menu.dataPage()) ? svgCloud() : "";
        Optional<AdminMenu> stored = storedMenu(menu.dataPage());
        if (stored.isEmpty()) {
            try {
                createMenu(menu.name(), menu.url(), icon, parentId, menu.order(), menu.type(), menu.dataPage());
            } catch (DataIntegrityViolationException raced) {
                // Another node that starts at the same moment has just added it.
                if (storedMenu(menu.dataPage()).isEmpty()) {
                    throw raced;
                }
            }
            return;
        }
        AdminMenu present = stored.get();
        present.setName(menu.name());
        present.setUrl(menu.url());
        present.setIcon(icon);
        present.setParentId(parentId);
        present.setMenuType(menu.type());
        menuRepository.save(present);
        menuQueryCache.invalidate();
    }

    private Optional<AdminMenu> storedMenu(String dataPage) {
        return menuRepository.findAllByDataPageOrderByIdAsc(dataPage).stream().findFirst();
    }

    private void ensureAiMonitorMenus() {
        // After the agents (6), as data-menu.sql places it: the same order would leave the two in the order the rows come.
        Long aiMonitorId = ensureMenu("menu.nav.aiMonitor", null, svgAiMonitor(), null, 7, "CORE", "ai-monitor");
        for (int i = 0; i < ZERO_TRUST_MENUS.size(); i++) {
            String[] menu = ZERO_TRUST_MENUS.get(i);
            ensureMenu(menu[0], menu[1], "", aiMonitorId, i + 1, "CORE", menu[2]);
        }
        // The AI monitor's pages now open the console's screens (AiMonitorController).
        List.of("ai-monitor-overview", "ai-monitor-llm", "ai-monitor-failures", "ai-monitor-readiness",
                "ai-monitor-operations").forEach(this::disableMenu);
    }

    private void disableMenu(String dataPage) {
        menuRepository.findAllByDataPageOrderByIdAsc(dataPage).stream()
                .filter(AdminMenu::isEnabled)
                .forEach(menu -> {
                    menu.setEnabled(false);
                    menuRepository.save(menu);
                });
    }

    private Long createMenu(String name, String url, String icon, Long parentId, int order, String type, String dataPage) {
        AdminMenu menu = AdminMenu.builder()
                .name(name).url(url).icon(icon).parentId(parentId)
                .menuOrder(order).menuType(type).dataPage(dataPage).enabled(true)
                .build();
        Long id = menuRepository.save(menu).getId();
        menuQueryCache.invalidate();
        return id;
    }

    private Long ensureMenu(String name, String url, String icon, Long parentId, int order, String type, String dataPage) {
        deduplicateMenusByDataPage();
        Optional<AdminMenu> existingMenu = menuRepository.findAllByDataPageOrderByIdAsc(dataPage).stream().findFirst();
        if (existingMenu.isPresent()) {
            AdminMenu menu = existingMenu.get();
            menu.setName(name);
            menu.setUrl(url);
            menu.setIcon(icon);
            menu.setParentId(parentId);
            menu.setMenuOrder(order);
            menu.setMenuType(type);
            menu.setDataPage(dataPage);
            menu.setEnabled(true);
            Long id = menuRepository.save(menu).getId();
            menuQueryCache.invalidate();
            return id;
        }
        return createMenu(name, url, icon, parentId, order, type, dataPage);
    }

    private String svgHome() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M2.25 12l8.954-8.955c.44-.439 1.152-.439 1.591 0L21.75 12M4.5 9.75v10.125c0 .621.504 1.125 1.125 1.125H9.75v-4.875c0-.621.504-1.125 1.125-1.125h2.25c.621 0 1.125.504 1.125 1.125V21h4.125c.621 0 1.125-.504 1.125-1.125V9.75M8.25 21h8.25\"/></svg>"; }
    private String svgShield() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z\"/></svg>"; }
    private String svgKey() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M15.75 5.25a3 3 0 013 3m3 0a6 6 0 01-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1121.75 8.25z\"/></svg>"; }
    private String svgPeople() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M15 19.128a9.38 9.38 0 002.625.372 9.337 9.337 0 004.121-.952 4.125 4.125 0 00-7.533-2.493M15 19.128v-.003c0-1.113-.285-2.16-.786-3.07M15 19.128v.106A12.318 12.318 0 018.624 21c-2.331 0-4.512-.645-6.374-1.766l-.001-.109a6.375 6.375 0 0111.964-3.07M12 6.375a3.375 3.375 0 11-6.75 0 3.375 3.375 0 016.75 0zm8.25 2.25a2.625 2.625 0 11-5.25 0 2.625 2.625 0 015.25 0z\"/></svg>"; }
    private String svgEye() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M2.036 12.322a1.012 1.012 0 010-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178z\"/><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M15 12a3 3 0 11-6 0 3 3 0 016 0z\"/></svg>"; }
    private String svgAiMonitor() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M9 3.75V6m6-2.25V6M9 18v2.25M15 18v2.25M3.75 9H6m-2.25 6H6M18 9h2.25M18 15h2.25M8.25 6h7.5A2.25 2.25 0 0118 8.25v7.5A2.25 2.25 0 0115.75 18h-7.5A2.25 2.25 0 016 15.75v-7.5A2.25 2.25 0 018.25 6z\"/><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M9.75 9.75h4.5v4.5h-4.5z\"/></svg>"; }
    private String svgAgents() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M9.813 15.904L9 18.75l-.813-2.846a4.5 4.5 0 00-3.09-3.09L2.25 12l2.846-.813a4.5 4.5 0 003.09-3.09L9 5.25l.813 2.846a4.5 4.5 0 003.09 3.09L15.75 12l-2.846.813a4.5 4.5 0 00-3.09 3.09zM18.259 8.715L18 9.75l-.259-1.035a3.375 3.375 0 00-2.455-2.456L14.25 6l1.036-.259a3.375 3.375 0 002.455-2.456L18 2.25l.259 1.035a3.375 3.375 0 002.456 2.456L21.75 6l-1.035.259a3.375 3.375 0 00-2.456 2.456z\"/></svg>"; }
    private String svgBuilding() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M3.75 21h16.5M4.5 3h15M5.25 3v18m13.5-18v18M9 6.75h1.5m-1.5 3h1.5m-1.5 3h1.5m3-6H15m-1.5 3H15m-1.5 3H15M9 21v-3.375c0-.621.504-1.125 1.125-1.125h3.75c.621 0 1.125.504 1.125 1.125V21\"/></svg>"; }
    private String svgCloud() { return "<svg fill=\"none\" stroke=\"currentColor\" viewBox=\"0 0 24 24\" width=\"24\" height=\"24\"><path stroke-linecap=\"round\" stroke-linejoin=\"round\" stroke-width=\"1.5\" d=\"M2.25 15a4.5 4.5 0 004.5 4.5H18a3.75 3.75 0 001.332-7.257 3 3 0 00-3.758-3.848 5.25 5.25 0 00-10.233 2.33A4.502 4.502 0 002.25 15z\"/></svg>"; }

    /**
     * Get menu tree filtered by user authorities and feature flags.
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<MenuNode> getMenuTreeForUser(Collection<? extends GrantedAuthority> authorities) {
        Set<String> userAuthorities = authorities.stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet());

        List<AdminMenu> allMenus = menuQueryCache.findAllWithRoles();

        List<AdminMenu> filtered = allMenus.stream()
                .filter(AdminMenu::isEnabled)
                .filter(this::isMenuVisibleHere)
                .filter(m -> isMenuAllowedForUser(m, userAuthorities))
                .toList();

        return buildTree(filtered, null);
    }

    /**
     * Get all menus for management, filtered by enabled feature flags (enterprise/saas).
     */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<AdminMenu> getAllMenus() {
        return menuQueryCache.findAllWithRoles().stream()
                .filter(this::isMenuVisibleHere)
                .toList();
    }

    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public Optional<AdminMenu> getMenuById(Long id) {
        return menuRepository.findById(id);
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public AdminMenu saveMenu(AdminMenu menu) {
        AdminMenu saved = menuRepository.save(menu);
        menuQueryCache.invalidate();
        menusChangedHere();
        return saved;
    }

    /**
     * Deletes the menu with its submenus, down to the last level: a submenu left behind would point at a parent that is
     * no longer there and be shown nowhere.
     */
    @Transactional(transactionManager = "contexaTransactionManager")
    public void deleteMenu(Long id) {
        List<AdminMenu> descendants = new ArrayList<>(getDescendants(id));
        // The deepest first, so no menu is deleted before the ones under it.
        Collections.reverse(descendants);
        menuRepository.deleteAll(descendants);
        menuRepository.deleteById(id);
        menuQueryCache.invalidate();
        menusChangedHere();
    }

    /** The submenus of the menu, of every level, the nearer ones first. */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<AdminMenu> getDescendants(Long id) {
        List<AdminMenu> descendants = new ArrayList<>();
        Set<Long> seen = new HashSet<>();
        seen.add(id);
        Deque<Long> parents = new ArrayDeque<>(List.of(id));
        while (!parents.isEmpty()) {
            for (AdminMenu child : menuRepository.findByParentIdOrderByMenuOrderAsc(parents.poll())) {
                if (child.getId() != null && seen.add(child.getId())) {
                    descendants.add(child);
                    parents.add(child.getId());
                }
            }
        }
        return descendants;
    }

    /** The menus under the data page, the key the seed finds a menu by. */
    @Transactional(transactionManager = "contexaTransactionManager", readOnly = true)
    public List<AdminMenu> getMenusByDataPage(String dataPage) {
        return menuRepository.findAllByDataPageOrderByIdAsc(dataPage);
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public void updateMenuOrder(Long menuId, int newOrder) {
        menuRepository.findById(menuId).ifPresent(menu -> {
            menu.setMenuOrder(newOrder);
            menuRepository.save(menu);
            menuQueryCache.invalidate();
            menusChangedHere();
        });
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public void toggleEnabled(Long menuId) {
        menuRepository.findById(menuId).ifPresent(menu -> {
            menu.setEnabled(!menu.isEnabled());
            menuRepository.save(menu);
            menuQueryCache.invalidate();
            menusChangedHere();
        });
    }

    @Transactional(transactionManager = "contexaTransactionManager")
    public void updateMenuRoles(Long menuId, Set<String> roleNames) {
        menuRepository.findById(menuId).ifPresent(menu -> {
            menu.clearRoles();
            if (roleNames != null) {
                roleNames.forEach(menu::addRole);
            }
            menuRepository.save(menu);
            menuQueryCache.invalidate();
            menusChangedHere();
        });
    }

    private boolean isMenuTypeAllowed(String menuType) {
        String normalized = normalizeMenuType(menuType);
        if ("CORE".equals(normalized)) return true;
        if ("ENTERPRISE".equals(normalized)) return enterpriseEnabled;
        if ("SAAS".equals(normalized)) return enterpriseEnabled && saasEnabled;
        return true;
    }

    private boolean isMenuVisibleHere(AdminMenu menu) {
        return isMenuTypeAllowed(menu.getMenuType()) && screenHere.test(menu.getDataPage());
    }

    private String normalizeMenuType(String menuType) {
        return menuType == null ? "" : menuType.trim().toUpperCase(Locale.ROOT);
    }

    private boolean isMenuAllowedForUser(AdminMenu menu, Set<String> userAuthorities) {
        Set<AdminMenuRole> roles = menu.getRoles();
        if (roles == null || roles.isEmpty()) return true;
        return roles.stream().anyMatch(r -> userAuthorities.contains(r.getRoleName()));
    }

    private List<MenuNode> buildTree(List<AdminMenu> menus, Long parentId) {
        return menus.stream()
                .filter(m -> Objects.equals(m.getParentId(), parentId))
                .map(m -> new MenuNode(
                        m.getId(), m.getName(), m.getUrl(), m.getIcon(),
                        m.getDataPage(), m.getMenuType(), m.isEnabled(),
                        m.getRoles().stream().map(AdminMenuRole::getRoleName).collect(Collectors.toSet()),
                        buildTree(menus, m.getId())
                ))
                .toList();
    }

    public record MenuNode(
            Long id, String name, String url, String icon,
            String dataPage, String menuType, boolean enabled,
            Set<String> roles, List<MenuNode> children
    ) {
        public MenuNode {
            icon = AdminMenuIcon.displayable(icon);
            url = AdminMenuUrl.linkable(url);
        }

        public boolean isGroup() {
            return url == null || url.isBlank();
        }

        public boolean hasChildren() {
            return children != null && !children.isEmpty();
        }
    }
}
