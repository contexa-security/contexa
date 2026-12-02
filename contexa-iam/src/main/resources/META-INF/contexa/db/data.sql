-- ============================================================
-- Contexa IAM Seed Data
-- Schema source-of-truth: contexa_tables.sql.
-- All INSERTs satisfy NOT NULL columns and are idempotent (ON CONFLICT DO NOTHING).
-- ============================================================

-- ----------------------------------------------------------------
-- APP_GROUP — required NOT NULL: enabled, created_at, group_name.
-- ----------------------------------------------------------------
INSERT INTO CTXA_APP_GROUP (group_id, group_name, description, enabled, created_at) VALUES
    (1, 'System administrators',  'Manages the whole system and holds the highest authority',  TRUE, CURRENT_TIMESTAMP),
    (2, 'Development division',      'Software development and research department',        TRUE, CURRENT_TIMESTAMP),
    (3, 'Infrastructure security team',  'Manages the servers, the network and the security infrastructure',  TRUE, CURRENT_TIMESTAMP),
    (4, 'Finance and accounting team',    'Handles the company''s finance and accounting',     TRUE, CURRENT_TIMESTAMP)
ON CONFLICT (group_id) DO NOTHING;

-- ----------------------------------------------------------------
-- ROLE — required NOT NULL: enabled, expression, created_at, role_name.
-- ----------------------------------------------------------------
INSERT INTO CTXA_ROLE (role_id, role_name, role_desc, enabled, expression, created_at) VALUES
    (1, 'ROLE_ADMIN',     'Administrator of the whole system',                                   TRUE, FALSE, CURRENT_TIMESTAMP),
    (2, 'ROLE_DEVELOPER', 'Development team - software development and customer data',         TRUE, FALSE, CURRENT_TIMESTAMP),
    (3, 'ROLE_INFRA',     'Infrastructure team - system operations and security',                  TRUE, FALSE, CURRENT_TIMESTAMP),
    (4, 'ROLE_FINANCE',   'Finance team - accounting and financial data',                    TRUE, FALSE, CURRENT_TIMESTAMP),
    (5, 'ROLE_USER',      'Regular user',                                          TRUE, FALSE, CURRENT_TIMESTAMP)
ON CONFLICT (role_id) DO NOTHING;

-- ----------------------------------------------------------------
-- GROUP_ROLES — required NOT NULL: assigned_at, group_id, role_id.
-- ----------------------------------------------------------------
INSERT INTO CTXA_GROUP_ROLES (group_id, role_id, assigned_at) VALUES
    (1, 1, CURRENT_TIMESTAMP),
    (2, 2, CURRENT_TIMESTAMP),
    (3, 3, CURRENT_TIMESTAMP),
    (4, 4, CURRENT_TIMESTAMP)
ON CONFLICT (group_id, role_id) DO NOTHING;

-- ----------------------------------------------------------------
-- ROLE_HIERARCHY_CONFIG — required NOT NULL: is_active, hierarchy_string.
-- ----------------------------------------------------------------
INSERT INTO CTXA_ROLE_HIERARCHY_CONFIG (hierarchy_id, description, hierarchy_string, is_active) VALUES
    (1, 'Standard four-level role hierarchy', 'ROLE_ADMIN > ROLE_DEVELOPER\nROLE_DEVELOPER > ROLE_INFRA\nROLE_INFRA > ROLE_USER', TRUE)
ON CONFLICT (hierarchy_id) DO NOTHING;



-- ----------------------------------------------------------------
-- POLICY — canonical seed policies.
-- id=1 is the public login page. id=2 keeps the remaining admin area to administrators (ROLE_ADMIN).
-- The self-service paths a signed-in user needs under /contexa/admin are seeded by name at the end of this file.
-- NOT NULL: is_active, priority, created_at, effect, name.
-- ----------------------------------------------------------------
INSERT INTO CTXA_POLICY (
    id, name, description, effect, priority, is_active,
    source, approval_status, friendly_description, created_at
) VALUES
    (
        1,
        'ALLOW_CONTEXA_ADMIN_LOGIN',
        'The /contexa/admin/login sign-in page can be reached before signing in.',
        'ALLOW',
        10,
        TRUE,
        'MANUAL',
        'NOT_REQUIRED',
        'The sign-in page is open to everyone.',
        CURRENT_TIMESTAMP
    ),
    (
        2,
        'ALLOW_CONTEXA_ADMIN_ADMINISTRATORS',
        'Only users with the administrator role (ROLE_ADMIN) can reach the /contexa/admin/** administration area.',
        'ALLOW',
        100,
        TRUE,
        'MANUAL',
        'NOT_REQUIRED',
        'Only users with the administrator role can reach the resources kept for administrators.',
        CURRENT_TIMESTAMP
    )
ON CONFLICT (id) DO UPDATE SET
                               name = EXCLUDED.name,
                               description = EXCLUDED.description,
                               effect = EXCLUDED.effect,
                               priority = EXCLUDED.priority,
                               is_active = EXCLUDED.is_active,
                               source = EXCLUDED.source,
                               approval_status = EXCLUDED.approval_status,
                               friendly_description = EXCLUDED.friendly_description,
                               updated_at = CURRENT_TIMESTAMP;

-- ----------------------------------------------------------------
-- POLICY_TARGET — canonical child rows of seed policies.
-- A child row is written only to a seed policy that has no row of its own of that kind (a new installation, or a
-- seed policy deleted outside the console), or updated where it is still the seed's row (an older installation).
-- An edit of a seed policy writes its targets, rules and conditions as new rows. The seed leaves such a policy as
-- the administrator saved it instead of grafting its own rows on it.
-- ----------------------------------------------------------------
INSERT INTO CTXA_POLICY_TARGET (
    id, policy_id, target_type, target_identifier, http_method, target_order, source_type
)
SELECT v.id, v.policy_id, v.target_type, v.target_identifier, v.http_method, v.target_order, v.source_type
FROM (VALUES
    (1, 1, 'URL', '/contexa/admin/login', 'ANY', 1, 'MANUAL'),
    (2, 2, 'URL', '/contexa/admin/**', 'ANY', 1, 'MANUAL')
) AS v(id, policy_id, target_type, target_identifier, http_method, target_order, source_type)
WHERE NOT EXISTS (SELECT 1 FROM CTXA_POLICY_TARGET t WHERE t.policy_id = v.policy_id AND t.id <> v.id)
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_TARGET t WHERE t.id = v.id AND t.policy_id <> v.policy_id)
ON CONFLICT (id) DO UPDATE SET
                               policy_id = EXCLUDED.policy_id,
                               target_type = EXCLUDED.target_type,
                               target_identifier = EXCLUDED.target_identifier,
                               http_method = EXCLUDED.http_method,
                               target_order = EXCLUDED.target_order,
                               source_type = EXCLUDED.source_type;

-- ----------------------------------------------------------------
-- POLICY_RULE — canonical child rows of seed policies.
-- ----------------------------------------------------------------
INSERT INTO CTXA_POLICY_RULE (id, policy_id, description)
SELECT v.id, v.policy_id, v.description
FROM (VALUES
    (1, 1, 'The sign-in page is open before signing in.'),
    (2, 2, 'Only users with the administrator role can reach the administration area.')
) AS v(id, policy_id, description)
WHERE NOT EXISTS (SELECT 1 FROM CTXA_POLICY_RULE r WHERE r.policy_id = v.policy_id AND r.id <> v.id)
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_RULE r WHERE r.id = v.id AND r.policy_id <> v.policy_id)
ON CONFLICT (id) DO UPDATE SET
                               policy_id = EXCLUDED.policy_id,
                               description = EXCLUDED.description;

-- ----------------------------------------------------------------
-- POLICY_CONDITION — canonical child rows of seed policies.
-- ----------------------------------------------------------------
-- Written under the seed rule only, which the statement above kept only where the policy is still the seed's.
INSERT INTO CTXA_POLICY_CONDITION (
    id, rule_id, condition_expression, authorization_phase, description
)
SELECT v.id, v.rule_id, v.condition_expression, v.authorization_phase, v.description
FROM (VALUES
    (
        1,
        1,
        1,
        'permitAll',
        'PRE_AUTHORIZE',
        'The sign-in page can be reached without signing in.'
    ),
    (
        2,
        2,
        2,
        'hasRole(''ADMIN'')',
        'PRE_AUTHORIZE',
        'The requesting user must hold the administrator role (ROLE_ADMIN).'
    )
) AS v(id, rule_id, policy_id, condition_expression, authorization_phase, description)
JOIN CTXA_POLICY_RULE r ON r.id = v.rule_id AND r.policy_id = v.policy_id
WHERE NOT EXISTS (SELECT 1 FROM CTXA_POLICY_CONDITION c WHERE c.rule_id = v.rule_id AND c.id <> v.id)
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_CONDITION c WHERE c.id = v.id AND c.rule_id <> v.rule_id)
ON CONFLICT (id) DO UPDATE SET
                               rule_id = EXCLUDED.rule_id,
                               condition_expression = EXCLUDED.condition_expression,
                               authorization_phase = EXCLUDED.authorization_phase,
                               description = EXCLUDED.description;

-- ----------------------------------------------------------------
-- CONDITION_TEMPLATE — required NOT NULL: spel_template, name.
-- ----------------------------------------------------------------
INSERT INTO CTXA_CONDITION_TEMPLATE (id, name, spel_template, category, parameter_count, description) VALUES
    (1, 'Business hours only',     '#isBusinessHours()',                  'Time-based', 0, 'Allows access only between 9 a.m. and 6 p.m.'),
    (2, 'Office IP range',  'hasIpAddress(''192.168.1.0/24'')',    'Location-based', 0, 'Allows access only from IP addresses of the office network.')
ON CONFLICT (id) DO NOTHING;

-- ----------------------------------------------------------------
-- SECURITY_SPEL — SpEL expression catalog.
-- ----------------------------------------------------------------
INSERT INTO CTXA_SECURITY_SPEL (name, expression, description, category) VALUES
    ('AUTHENTICATED',        'isAuthenticated()',      'Authenticated user only',                'AUTH'),
    ('FULLY_AUTHENTICATED',  'isFullyAuthenticated()', 'Fully authenticated (not remember-me)',  'AUTH'),
    ('REMEMBER_ME',          'isRememberMe()',         'Remember-me authentication',             'AUTH'),
    ('ANONYMOUS',            'isAnonymous()',          'Anonymous user only',                    'AUTH'),
    ('PERMIT_ALL',           'permitAll',              'Allow all access',                       'AUTH'),
    ('DENY_ALL',             'denyAll',                'Deny all access',                        'AUTH'),
    ('POLICY_1_ADMIN_LOGIN_PERMIT_ALL',
     'permitAll',
     'policy id=1: the /contexa/admin/login sign-in page can be reached without signing in.',
     'POLICY'),
    ('POLICY_2_ADMIN_AUTHENTICATED',
     'hasRole(''ADMIN'')',
     'policy id=2: only users with the administrator role (ROLE_ADMIN) can reach the /contexa/admin/** administration area.',
     'POLICY')
ON CONFLICT (name) DO UPDATE SET
                                  expression = EXCLUDED.expression,
                                  description = EXCLUDED.description,
                                  category = EXCLUDED.category;

-- ----------------------------------------------------------------
-- PERMISSION — the CRUD permissions (READ, WRITE, UPDATE, DELETE).
-- The access center grants them with a role, and the quick, batch and AI policies of the policy center write them
-- in conditions as hasAuthority('READ') and the like. Seeded by name, and a row an installation made of its own is kept.
-- ----------------------------------------------------------------
INSERT INTO CTXA_PERMISSION (
    permission_name, friendly_name, description, target_type, action_type, auto_created, created_at
) VALUES
    ('READ',   'Read', 'Can read the resource.', 'CRUD', 'READ',   FALSE, CURRENT_TIMESTAMP),
    ('WRITE',  'Create', 'Can create the resource.', 'CRUD', 'WRITE',  FALSE, CURRENT_TIMESTAMP),
    ('UPDATE', 'Update', 'Can update the resource.', 'CRUD', 'UPDATE', FALSE, CURRENT_TIMESTAMP),
    ('DELETE', 'Delete', 'Can delete the resource.', 'CRUD', 'DELETE', FALSE, CURRENT_TIMESTAMP)
ON CONFLICT (permission_name) DO NOTHING;

-- ----------------------------------------------------------------
-- SHEDLOCK — no seed row.
-- ShedLock rows are runtime lock state. Pre-seeding lock_until/locked_by can
-- create stale scheduler locks, so only the table schema is required.
-- ----------------------------------------------------------------


-- ----------------------------------------------------------------
-- Sequence sync (PostgreSQL identity columns).
-- Keep future inserted rows from reusing ids after fixed seed rows.
-- Use plain statements because Spring SQL initialization splits this file on
-- semicolons and cannot safely execute procedural blocks.
-- ----------------------------------------------------------------
SELECT setval('ctxa_users_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_users), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_users), 0) > 0)
WHERE to_regclass('ctxa_users_id_seq') IS NOT NULL;

SELECT setval('ctxa_app_group_group_id_seq', GREATEST(COALESCE((SELECT MAX(group_id) FROM ctxa_app_group), 0), 1), COALESCE((SELECT MAX(group_id) FROM ctxa_app_group), 0) > 0)
WHERE to_regclass('ctxa_app_group_group_id_seq') IS NOT NULL;

SELECT setval('ctxa_role_role_id_seq', GREATEST(COALESCE((SELECT MAX(role_id) FROM ctxa_role), 0), 1), COALESCE((SELECT MAX(role_id) FROM ctxa_role), 0) > 0)
WHERE to_regclass('ctxa_role_role_id_seq') IS NOT NULL;

SELECT setval('ctxa_role_hierarchy_config_hierarchy_id_seq', GREATEST(COALESCE((SELECT MAX(hierarchy_id) FROM ctxa_role_hierarchy_config), 0), 1), COALESCE((SELECT MAX(hierarchy_id) FROM ctxa_role_hierarchy_config), 0) > 0)
WHERE to_regclass('ctxa_role_hierarchy_config_hierarchy_id_seq') IS NOT NULL;

SELECT setval('ctxa_policy_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_policy), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_policy), 0) > 0)
WHERE to_regclass('ctxa_policy_id_seq') IS NOT NULL;

SELECT setval('ctxa_policy_target_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_policy_target), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_policy_target), 0) > 0)
WHERE to_regclass('ctxa_policy_target_id_seq') IS NOT NULL;

SELECT setval('ctxa_policy_rule_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_policy_rule), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_policy_rule), 0) > 0)
WHERE to_regclass('ctxa_policy_rule_id_seq') IS NOT NULL;

SELECT setval('ctxa_policy_condition_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_policy_condition), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_policy_condition), 0) > 0)
WHERE to_regclass('ctxa_policy_condition_id_seq') IS NOT NULL;

SELECT setval('ctxa_condition_template_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_condition_template), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_condition_template), 0) > 0)
WHERE to_regclass('ctxa_condition_template_id_seq') IS NOT NULL;

SELECT setval('ctxa_security_spel_id_seq', GREATEST(COALESCE((SELECT MAX(id) FROM ctxa_security_spel), 0), 1), COALESCE((SELECT MAX(id) FROM ctxa_security_spel), 0) > 0)
WHERE to_regclass('ctxa_security_spel_id_seq') IS NOT NULL;

-- ----------------------------------------------------------------
-- Self-service paths under the admin area.
-- A blocked user (whose only authority is ROLE_BLOCKED) asks for the release of the block, and a user whose request
-- waits for the analysis follows it, through /contexa/admin/api/aiam/... These stay open to every signed-in user and
-- come before the administrators-only ctxa_policy (priority 20 < 100).
-- Seeded by name with ids from the sequences, so rows an installation created never collide with them.
-- ----------------------------------------------------------------
INSERT INTO CTXA_POLICY (
    name, description, effect, priority, is_active,
    source, approval_status, friendly_description, created_at
) VALUES (
    'ALLOW_CONTEXA_ZERO_TRUST_SELF_SERVICE',
    '/contexa/admin/api/aiam/zero-trust/** and /contexa/admin/api/aiam/sse/zero-trust/** are the paths signed-in users use for themselves.',
    'ALLOW',
    20,
    TRUE,
    'MANUAL',
    'NOT_REQUIRED',
    'Any signed-in user can ask for the release of a block and follow an analysis that is pending.',
    CURRENT_TIMESTAMP
)
ON CONFLICT (name) DO UPDATE SET
                               description = EXCLUDED.description,
                               effect = EXCLUDED.effect,
                               priority = EXCLUDED.priority,
                               is_active = EXCLUDED.is_active,
                               source = EXCLUDED.source,
                               approval_status = EXCLUDED.approval_status,
                               friendly_description = EXCLUDED.friendly_description;

INSERT INTO CTXA_POLICY_TARGET (policy_id, target_type, target_identifier, http_method, target_order, source_type)
SELECT p.id, 'URL', '/contexa/admin/api/aiam/zero-trust/**', 'ANY', 1, 'MANUAL'
FROM CTXA_POLICY p
WHERE p.name = 'ALLOW_CONTEXA_ZERO_TRUST_SELF_SERVICE'
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_TARGET t
                  WHERE t.policy_id = p.id AND t.target_identifier = '/contexa/admin/api/aiam/zero-trust/**');

INSERT INTO CTXA_POLICY_TARGET (policy_id, target_type, target_identifier, http_method, target_order, source_type)
SELECT p.id, 'URL', '/contexa/admin/api/aiam/sse/zero-trust/**', 'ANY', 2, 'MANUAL'
FROM CTXA_POLICY p
WHERE p.name = 'ALLOW_CONTEXA_ZERO_TRUST_SELF_SERVICE'
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_TARGET t
                  WHERE t.policy_id = p.id AND t.target_identifier = '/contexa/admin/api/aiam/sse/zero-trust/**');

INSERT INTO CTXA_POLICY_RULE (policy_id, description)
SELECT p.id, 'Signed-in users can ask for the release of their own block and follow their pending analysis.'
FROM CTXA_POLICY p
WHERE p.name = 'ALLOW_CONTEXA_ZERO_TRUST_SELF_SERVICE'
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_RULE r WHERE r.policy_id = p.id);

INSERT INTO CTXA_POLICY_CONDITION (rule_id, condition_expression, authorization_phase, description)
SELECT r.id, 'isAuthenticated()', 'PRE_AUTHORIZE', 'The requesting user must be signed in.'
FROM CTXA_POLICY_RULE r
JOIN CTXA_POLICY p ON p.id = r.policy_id
WHERE p.name = 'ALLOW_CONTEXA_ZERO_TRUST_SELF_SERVICE'
  AND NOT EXISTS (SELECT 1 FROM CTXA_POLICY_CONDITION c WHERE c.rule_id = r.id);
