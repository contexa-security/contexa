/*
 * Prompt quality assurance: the sealed evidence, the two sealed prompt screens joined. The list
 * answers which decisions were sealed and whether their record is whole: the band (the period, the sealed count), four
 * key numbers, the filter box and the list with the three checks of the evidence audit. A decision answers what it was
 * made from: "replay" and "add as a case", the decision beside the audit of its record, what went into it (the prompt,
 * the facts, the answer) and its replays. The inspection again, the inspection of a period and the replay are those of
 * the sealed prompt screens. Load after console-common.js and pqa-parts.js.
 */
(function (global) {
    'use strict';

    const ZT = global.ZT;
    const P = global.PQA;
    const root = document.getElementById('zt-console');
    if (!ZT || !P || !root) {
        return;
    }
    const el = ZT.el;
    const m = (key, ...args) => ZT.t('pqa.evidence.' + key, ...args);
    const content = document.getElementById('zt-content');
    const band = document.getElementById('zt-band');
    const api = root.dataset.apiBase;
    const pages = root.dataset.pagesBase;
    const inspectionApi = root.dataset.inspectionApi;
    const replayApi = root.dataset.replayApi;
    const packageId = root.dataset.packageId;

    /** The checks of the evidence audit in their order: the code, the list's column and the key card's icon. */
    const CHECKS = [{code: 'SEAL_INTEGRITY', column: 'integrity', icon: 'fa-fingerprint'},
        {code: 'BUNDLE_TRACE', column: 'trace', icon: 'fa-route'},
        {code: 'SOURCE_TRUTH', column: 'source', icon: 'fa-database'}];
    const RESULT_STATUS = {OK: 'GOOD', MISMATCH: 'BAD', UNCHECKED: 'WARN'};
    const ACTIONS = ['ALLOW', 'CHALLENGE', 'ESCALATE', 'BLOCK'];
    const RESULTS = ['PROBLEM', 'INTEGRITY', 'TRACE', 'SOURCE', 'UNCHECKED', 'WHOLE'];
    /** The verdicts of the latest result, what needs work first (PromptInspectionScreen.VERDICTS), and their tones. */
    const VERDICTS = ['FAIL', 'INCOMPLETE', 'PASS', 'NOT_APPLICABLE', 'ERROR', 'NOT_INSPECTED'];
    const VERDICT_STATUS = {FAIL: 'BAD', INCOMPLETE: 'WARN', ERROR: 'BAD', PASS: 'GOOD'};
    /** A line's state as the sealed prompt detail coloured it, and its tone. */
    const LINE_STATUS = {MISMATCH: 'BAD', UNVERIFIABLE: 'WARN', MATCHED: 'GOOD'};
    const FILTERS = ['action', 'version', 'result', 'verdict', 'checkCode', 'user', 'block', 'entry'];
    /** The lines of a prompt shown open; a longer prompt starts folded. */
    const OPEN_LINES = 40;
    const PAGE_SIZE = 20;

    /** The name of a check: one of the audit, or one an earlier inspector ran, as its stored result names it. */
    function checkName(code) {
        const key = 'pqa.evidence.check.' + code;
        return ZT.t(key) !== key ? ZT.t(key) : ZT.t('promptInspection.check.' + code);
    }

    function resultChip(result) {
        return ZT.statusChip(RESULT_STATUS[result] || 'WARN', m('result.' + (result || 'UNCHECKED')));
    }

    function actionChip(action) {
        return action ? ZT.chip(action) : ZT.statusChip(null, '—');
    }

    function verdictWord(verdict) {
        return ZT.t('promptInspection.verdict.' + (verdict || 'NOT_INSPECTED'));
    }

    function verdictChip(verdict) {
        return ZT.statusChip(VERDICT_STATUS[verdict] || null, verdictWord(verdict));
    }

    function target(row) {
        return [row.httpMethod, row.requestPath].filter(Boolean).join(' ') || '—';
    }

    function detailHref(id) {
        return P.scoped(pages + '/' + encodeURIComponent(id));
    }

    // ===== the list =====

    function listKpis(totals) {
        const tone = count => count > 0 ? 'red' : 'green';
        const card = (check, count, filter) => P.span(ZT.kpi({tone: tone(count), icon: check.icon,
            label: m('check.' + check.code), value: ZT.shortCount(count), sub: m('kpi.' + check.code + '.sub'),
            title: m('check.' + check.code + '.def'), href: P.address({result: filter, page: null})}), 3);
        return P.grid(P.span(ZT.kpi({tone: 'indigo', icon: 'fa-stamp', label: m('kpi.sealed'),
            value: ZT.shortCount(totals.sealed), sub: totals.shadow > 0
                ? m('kpi.sealedSub.shadow', ZT.shortCount(totals.stopped), ZT.shortCount(totals.allowed),
                    ZT.shortCount(totals.shadow))
                : m('kpi.sealedSub', ZT.shortCount(totals.stopped), ZT.shortCount(totals.allowed)),
            title: m('kpi.sealedDef')}), 3),
        card(CHECKS[0], totals.integrity, 'INTEGRITY'), card(CHECKS[1], totals.trace, 'TRACE'),
        card(CHECKS[2], totals.source, 'SOURCE'));
    }

    /** The policy center's filter box: a choice per filter, the search of the request path, and the clearing. */
    function filterBox(page) {
        const params = ZT.query();
        const all = m('filter.all');
        const choice = (name, values, label) => {
            const current = params.get(name) || '';
            const options = values.slice();
            if (current && !options.includes(current)) {
                options.push(current);
            }
            const select = el('select', {class: 'modern-select', name, 'aria-label': m('filter.' + name)},
                el('option', {value: '', text: all}), options.map(value => el('option', {value,
                    text: label ? label(value) : value})));
            select.value = current;
            select.title = current ? select.options[select.selectedIndex].text : '';
            return P.field(m('filter.' + name), select);
        };
        // The sealed prompt list filtered by the latest result's verdict and by a check with a finding: both stay.
        const fields = [choice('action', ACTIONS, action => ZT.t('zt.console.ui.action.' + action)),
            choice('version', page.versions || []), choice('result', RESULTS, result => m('filter.result.' + result)),
            choice('verdict', VERDICTS, verdictWord), choice('checkCode', CHECKS.map(check => check.code), checkName)];
        // The user, one of the period's or typed, and, as the sealed prompt list filtered, a finding in a block, with
        // an entry, or both.
        const typed = ['user', 'block', 'entry'].map(name => el('input', {type: 'text', class: 'modern-input', name,
            maxlength: name === 'user' ? '255' : '128', list: name === 'user' ? 'pqa-evidence-users' : null,
            placeholder: m('filter.' + name + 'Hint'), 'aria-label': m('filter.' + name), value: params.get(name) || ''}));
        const users = el('datalist', {id: 'pqa-evidence-users'}, (page.users || []).map(user => el('option',
            {value: user})));
        typed.forEach(input => fields.push(P.field(m('filter.' + input.name), input)));
        const search = el('input', {type: 'search', class: 'modern-input', name: 'q', placeholder: m('filter.q'),
            'aria-label': m('filter.q'), value: params.get('q') || ''});
        const submit = P.button(m('filter.search'), 'fa-search', 'primary', {type: 'submit'});
        const clear = P.button(m('filter.clear'), 'fa-times', 'secondary');
        const formNode = el('form', {class: 'zt-filter-form', 'aria-label': m('filter.title')},
            el('div', {class: 'zt-filter-grid'}, fields), users, el('div', {class: 'zt-filter-search'}, search, submit, clear));
        formNode.addEventListener('change', event => {
            if (event.target && event.target.tagName === 'SELECT') {
                go({[event.target.name]: event.target.value, page: null});
            }
        });
        formNode.addEventListener('submit', event => {
            event.preventDefault();
            const values = {q: search.value.trim(), page: null};
            typed.forEach(input => values[input.name] = input.value.trim());
            go(values);
        });
        clear.addEventListener('click', () => {
            const cleared = {q: null, page: null};
            FILTERS.forEach(name => cleared[name] = null);
            go(cleared);
        });
        return el('div', {class: 'filter-container zt-filter-box'}, formNode);
    }

    /** When the row's result was made and by which inspector; an earlier one's is told apart from this build's. */
    function inspectedCell(row, inspector) {
        if (!row.inspectedAt) {
            return el('td', {class: 'zt-num zt-wide', text: '—'});
        }
        const earlier = Boolean(inspector) && row.inspectorVersion !== inspector;
        return el('td', {class: 'zt-num zt-wide', 'data-earlier-inspector': earlier ? '' : null,
            title: ZT.time(row.inspectedAt) + ' · ' + (row.inspectorVersion || '—')
                + (earlier ? ' · ' + m('list.earlierTip', inspector) : '')},
        el('div', {text: ZT.shortTime(row.inspectedAt)}),
        el('div', {class: 'zt-muted', text: earlier ? m('list.earlier') : row.inspectorVersion || '—'}));
    }

    /** Results of an earlier inspector stand in the period: how many, and that this build's inspector is on its way. */
    function earlierNote(page) {
        const totals = page.totals;
        return totals.earlier > 0 ? el('div', {class: 'zt-alert max-sm:!grid-cols-1', role: 'note',
            'data-form': 'earlier-inspector'}, ZT.statusChip('INFO', m('list.earlier')),
        el('span', {text: m('list.earlierNote', ZT.count(totals.earlier), ZT.count(totals.earlierMismatched),
            page.inspectorVersion)})) : null;
    }

    /** The version the decision was made with; a shadow run's answer was applied to nobody, so its row says so. */
    function versionCell(row) {
        const version = row.version || '—';
        const shadow = row.stage === 'SHADOW';
        return el('td', {class: 'zt-wide', title: shadow ? version + ' · ' + m('band.shadow') : version},
            el('div', {text: version}), shadow ? el('div', {class: 'zt-muted', text: m('list.shadow')}) : null);
    }

    function listTable(page) {
        const result = (value) => el('td', {class: 'zt-cell-chips zt-wide'}, resultChip(value));
        const rows = page.rows.map(row => {
            const who = ZT.time(row.capturedAt) + ' · ' + (row.userId || '—');
            const href = detailHref(row.packageId);
            const line = el('tr', {tabindex: '0', 'data-selectable': true, 'data-package': row.packageId},
                // The sealed prompt list named a decision by its package id: it is in the link's title.
                // When and who stand on lines of their own, so the many columns beside them never cut the user.
                el('td', {title: who + ' · ' + row.packageId}, el('a', {class: 'zt-link', href},
                    el('span', {class: 'zt-line', text: ZT.shortTime(row.capturedAt)}),
                    el('span', {class: 'zt-line', text: row.userId || '—'}))),
                el('td', {class: 'zt-fill zt-fill-room', title: target(row), text: target(row)}),
                el('td', {class: 'zt-cell-chips'}, actionChip(row.action)),
                versionCell(row), result(row.integrity), result(row.trace), result(row.source),
                el('td', {class: 'zt-cell-chips zt-wide'}, verdictChip(row.verdict)),
                el('td', {class: 'zt-num zt-wide', title: row.mismatchCount != null ? m('list.countsTip',
                    ZT.count(row.mismatchCount), ZT.count(row.unverifiableCount)) : null,
                text: row.mismatchCount != null ? ZT.count(row.mismatchCount) + ' · ' + ZT.count(row.unverifiableCount)
                    : '—'}),
                inspectedCell(row, page.inspectorVersion));
            line.addEventListener('keydown', event => {
                if (event.key === 'Enter') {
                    global.location.assign(href);
                }
            });
            return line;
        });
        const columns = [m('column.who'), m('column.target'), m('column.action'), m('column.version'),
            m('check.SEAL_INTEGRITY'), m('check.BUNDLE_TRACE'), m('check.SOURCE_TRUTH'), m('history.verdict'),
            m('list.counts'), m('list.inspected')];
        const numbers = [8, 9];
        return el('div', {class: 'modern-table zt-table-wrap'}, el('table', {class: 'zt-table'},
            el('caption', {class: 'zt-sr-only', text: m('list.title')}),
            el('thead', {}, el('tr', {}, columns.map((label, index) => el('th', {scope: 'col',
                class: index >= 3 ? 'zt-wide' + (numbers.includes(index) ? ' zt-num' : '') : null, text: label})))),
            el('tbody', {}, rows)));
    }

    function pager(page) {
        const first = page.total ? page.page * page.size + 1 : 0;
        const last = Math.min(page.total, (page.page + 1) * page.size);
        const previous = P.button(m('list.previous'), 'fa-chevron-left', 'secondary',
            {disabled: page.page <= 0 ? true : null});
        const next = el('button', {type: 'button', class: 'modern-btn-secondary',
            disabled: last >= page.total ? true : null}, el('span', {text: m('list.next')}),
        el('i', {class: 'fas fa-chevron-right', 'aria-hidden': 'true'}));
        previous.addEventListener('click', () => go({page: page.page - 1 > 0 ? page.page - 1 : null}));
        next.addEventListener('click', () => go({page: page.page + 1}));
        return el('div', {class: 'zt-card-foot'}, previous, next,
            P.muted(m('list.page', ZT.count(first), ZT.count(last), ZT.count(page.total))));
    }

    function go(changes) {
        global.history.replaceState(null, '', P.address(changes));
        drawList();
    }

    async function drawList() {
        const params = ZT.query();
        const period = P.range();
        const values = {from: period.from, to: period.to, page: params.get('page'), size: PAGE_SIZE,
            q: params.get('q')};
        FILTERS.forEach(name => values[name] = params.get(name));
        let page;
        try {
            page = await P.call(api + P.query(values));
        } catch (error) {
            band.replaceChildren();
            ZT.failed(content, error);
            return;
        }
        band.replaceChildren(el('span', {text: m('band.sealed', ZT.count(page.totals.sealed))}),
            ZT.info(m('band.note')));
        const list = ZT.card(m('list.title'), m('list.aside'), page.rows.length ? P.form('evidence-table',
            listTable(page)) : P.form('empty-state', P.emptyState(m('list.empty'), 'fa-stamp')));
        if (page.rows.length) {
            list.append(pager(page));
        }
        content.replaceChildren(...[earlierNote(page), listKpis(page.totals), filterBox(page), P.grid(P.span(list, 12))]
            .filter(Boolean));
    }

    /** The automatic round inspects the period again; its progress is how many of the period's decisions are left. */
    async function reinspectPeriod(button) {
        const period = P.range();
        button.disabled = true;
        try {
            let status = await P.call(inspectionApi + '/reinspections', {method: 'POST', body: period});
            P.notice('note', m('reinspect.started', ZT.count(status.uninspected)));
            while (status.uninspected > 0) {
                await new Promise(resolve => global.setTimeout(resolve, 5000));
                status = await P.call(inspectionApi + '/reinspections' + P.query(period));
                if (status.uninspected > 0) {
                    P.notice('note', m('reinspect.progress', ZT.count(status.uninspected), ZT.count(status.packages)));
                }
            }
            await drawList();
            P.notice('good', m('reinspect.done', ZT.count(status.packages)));
        } catch (error) {
            P.notice('bad', m('reinspect.failed'));
        } finally {
            button.disabled = false;
        }
    }

    function startList() {
        const again = P.button(m('reinspect.period'), 'fa-sync-alt', 'secondary', {title: m('reinspect.periodTip'),
            'data-pqa-action': 'reinspect-period'});
        again.addEventListener('click', () => reinspectPeriod(again));
        root.querySelector('.zt-toolbar').replaceChildren(again);
        P.periods(document.getElementById('zt-period'), drawList, {custom: true});
        drawList();
    }

    // ===== a sealed decision =====

    /**
     * The reasons the three checks and the inspector state a finding with, which a stored result keeps as it was
     * written, by the message that says each in the reader's words.
     */
    const REASONS = {
        'the package was drawn with a bundle this build no longer ships, so it cannot be inspected again':
            'earlierVersion',
        'the user prompt is not a dictionary prompt, so the check does not read its lines': 'reason.notDictionary',
        "the package was drawn with another bundle's prompt dictionary or render, so it is not read against this one":
            'reason.otherDictionary',
        'the sealed source does not read, so what is drawn from it is not compared': 'reason.sourceUnread',
        'the prompts the model got are not both sealed': 'reason.promptsMissing',
        'the last model call stage carries no prompt hash': 'reason.callHashMissing',
        'the sealed prompt is not the one the last model call sent': 'reason.callPromptDiffers',
        'the decision recorded no model call stages to compare its retries with': 'reason.retryStagesMissing',
        'the retries do not read as a list': 'reason.retriesUnread',
        'the retries do not name the retry a model call stage recorded': 'reason.retriesDiffer',
        'the retries name a retry no model call stage recorded': 'reason.retriesExtra',
        'the single retry fields do not name the retry of the last model call': 'reason.retryFieldsDiffer',
        'the package names a signing key this installation does not hold': 'reason.keyNotHeld',
        'the store could not say what is kept around the package': 'reason.storeUnread',
        'the package carries no package hash, or a sealed prompt has no hash': 'reason.packageHashMissing',
        'the package carries no signature although this installation signs the packages it seals': 'reason.unsigned',
        'the package sealed before this one is gone: the chain of packages is broken here': 'reason.chainBroken',
        'the package names a signing key this installation never held': 'reason.keyUnknown',
        'the sealed package changed after it was sealed': 'reason.changed',
        'the prompt the model got differs from the rendered prompt without a recorded reason': 'reason.promptDiffers',
        'the sealed package cannot be traced by its request id': 'reason.requestIdMissing',
        'the request facts sealed with the package name another request': 'reason.requestIdDiffers',
        'no prompt release registry is read for the trace': 'reason.noRegistry',
        'the sealed package carries no governance descriptor': 'reason.descriptorMissing',
        'the sealed prompt version is not a release of the registry': 'reason.versionUnknown',
        "the sealed contract version is not the release's": 'reason.contractDiffers',
        'the sealed prompt artifact hash is none the release was published with': 'reason.artifactDiffers',
        'the release the prompt was sealed under has no approval': 'reason.approvalMissing',
        "no host source is integrated, so the facts are not compared with the host's records": 'reason.noHostSource',
        "the host does not keep the records of this decision, so the facts are not compared with the host's records":
            'reason.notKept',
        "the decision's context is not sealed, so the host's facts are not compared": 'reason.contextMissing',
        'the sealed context keeps no structured value of this line, so the fact is not compared':
            'reason.noStructuredValue',
        "the host's source keeps the fact but the sealed decision did not collect it": 'reason.notCollected',
        "the sealed decision collected another value than the host's source keeps": 'reason.otherValue'
    };
    /** The reasons that name the field they speak of. */
    const FIELD_REASONS = [[/^the package carries no (\S+)$/, 'reason.hashMissing'],
        [/^the (\S+) does not match the sealed prompt$/, 'reason.hashDiffers'],
        [/^the governance descriptor does not name its (\S+)$/, 'reason.descriptorField']];

    /** The reason of a finding in the reader's words; one of an inspector this screen does not know keeps its text. */
    function reasonText(reason) {
        if (REASONS[reason]) {
            return m('finding.' + REASONS[reason]);
        }
        const named = FIELD_REASONS.map(([pattern, key]) => [pattern.exec(reason), key]).find(([found]) => found);
        return named ? m('finding.' + named[1], named[0][1]) : reason;
    }

    /** Whether a finding is a mismatch or could not be checked, in the reader's words; none for an unknown outcome. */
    function outcomeWord(outcome) {
        const key = 'pqa.evidence.finding.outcome.' + outcome;
        return outcome && ZT.t(key) !== key ? m('finding.outcome.' + outcome) : null;
    }

    function findingText(finding) {
        const place = [finding.block, finding.entry].filter(Boolean).join('.') + (finding.factId
            ? ' [' + finding.factId + ']' : '');
        const parts = [outcomeWord(finding.outcome), checkName(finding.checkCode) + (place ? ' · ' + place : '')]
            .filter(Boolean);
        if (finding.actual != null && finding.actual !== '') {
            parts.push(m('finding.actual', finding.actual));
        }
        if (finding.expected != null && finding.expected !== '') {
            parts.push(m('finding.expected', finding.expected));
        }
        if (finding.sourceRef) {
            parts.push(m('finding.source', finding.sourceRef));
        }
        if (finding.reason) {
            parts.push(m('finding.reason', reasonText(finding.reason)));
        }
        return parts.join(' · ');
    }

    function decisionSentence(detail) {
        const user = detail.userId || '—';
        return m('detail.sentence.' + (ACTIONS.includes(detail.action) ? detail.action : 'NONE'), user, target(detail));
    }

    function decisionCard(detail) {
        const rows = el('div', {class: 'zt-result-rows'}, [
            [m('column.who'), ZT.time(detail.capturedAt) + ' · ' + (detail.userId || '—')],
            [m('column.target'), target(detail) + (detail.resourceId ? ' (' + detail.resourceId + ')' : '')],
            [m('column.version'), detail.version || '—'],
            [m('detail.model'), detail.model || '—']].map(([label, value]) => el('div', {class: 'zt-result-row'},
            el('span', {class: 'zt-result-name', text: label}),
            el('span', {class: 'zt-result-value pv-wrap', text: value}))));
        return ZT.card(m('detail.decision'), m('detail.decisionAside'),
            P.form('decision-line', el('div', {class: 'zt-conclusion'}, actionChip(detail.action),
                el('strong', {class: 'min-w-0', style: {overflowWrap: 'anywhere'}, text: decisionSentence(detail)}))),
            P.form('decision-rows', rows),
            detail.reason ? el('figure', {class: 'zt-quote'}, el('figcaption', {text: m('detail.reason')}),
                el('blockquote', {text: detail.reason})) : null);
    }

    function storedText(inspection) {
        const stored = inspection.stored;
        return !stored ? m('detail.stored.none') : !stored.sameInspector ? m('detail.stored.other', stored.inspectorVersion)
            : stored.sameFindings ? m('detail.stored.same') : m('detail.stored.differs');
    }

    /**
     * As PV.fold does on the version screens: what a folded part holds is out of the page until it is opened,
     * since a closed details still lays it out under its summary in some browsers, here over the card's foot. It comes
     * back each time the part opens. The parts it hides have no display of their own, so their hidden holds.
     */
    function folded(details) {
        const parts = [...details.children].filter(child => child.tagName !== 'SUMMARY');
        const show = () => parts.forEach(part => {
            part.hidden = !details.open;
        });
        show();
        details.addEventListener('toggle', show);
        return details;
    }

    /**
     * The stored results as rows of the card's own kind, as its checks are: each result's time with its
     * inspector, dictionary, counts and start in words beside its verdict badge, wrapping in the card's width. A table
     * of seven columns cannot keep its numbers and heads whole in a third of the screen.
     */
    function historyRows(history) {
        return P.form('history-rows', el('div', {style: {marginTop: '0.5rem'}}, el('div', {class: 'zt-result-rows'},
            history.map(row => el('div', {class: 'zt-result-row'},
                el('span', {class: 'zt-result-name'}, el('span', {class: 'zt-item'},
                    el('span', {text: row.inspectedAt ? ZT.time(row.inspectedAt) : '—'}),
                    el('span', {class: 'zt-muted', text: [[m('history.inspector'), row.inspectorVersion || '—'],
                        [m('history.dictionary'), row.dictionaryVersion || '—'],
                        [m('history.mismatch'), ZT.count(row.mismatchCount)],
                        [m('history.unverifiable'), ZT.count(row.unverifiableCount)],
                        [m('history.trigger'), ZT.t('promptInspection.trigger.' + row.trigger)]]
                        .map(([label, value]) => label + ' ' + value).join(' · ')}))),
                verdictChip(row.verdict))))));
    }

    function historyBlock(inspection) {
        const history = inspection.history || [];
        if (!history.length) {
            return null;
        }
        const changes = inspection.changes;
        return folded(el('details', {class: 'zt-item'}, el('summary', {class: 'zt-link', text: m('history.title',
            ZT.count(history.length))}), changes ? P.muted(m('history.changes', changes.comparedVersion,
            ZT.count((changes.disappeared || []).length), ZT.count((changes.appeared || []).length),
            changes.comparedAt ? ZT.time(changes.comparedAt) : '—')) : null,
        ...(changes ? (changes.disappeared || []).map(finding => el('div', {class: 'zt-fact',
            text: m('history.gone', findingText(finding))})).concat((changes.appeared || []).map(finding =>
            el('div', {class: 'zt-fact', text: m('history.new', findingText(finding))}))) : []), historyRows(history)));
    }

    function wholeCard(detail) {
        const inspection = detail.inspection;
        // The counts of each check, as the sealed prompt detail's table of checks showed them.
        const rows = el('div', {class: 'zt-result-rows'}, detail.checks.map(check => el('div',
            {class: 'zt-result-row', title: m('check.' + check.code + '.def'), 'data-check': check.code},
            el('span', {class: 'zt-result-name'}, el('span', {class: 'zt-item'},
                el('span', {text: m('check.' + check.code)}),
                el('span', {class: 'zt-muted', 'data-counts': check.code, text: m('detail.counts',
                    ZT.count(check.matched), ZT.count(check.mismatched), ZT.count(check.unverifiable))}))),
            resultChip(check.result))));
        const notes = detail.checks.flatMap(check => check.findings.map(finding => el('div', {class: 'zt-fact',
            text: findingText(finding)})));
        const card = ZT.card(m('detail.whole'), m('detail.wholeAside'), P.form('check-badges', rows), ...notes,
            P.muted(m('detail.inspector', detail.packageId, inspection.inspectorVersion,
                inspection.dictionaryVersion || '—', inspection.layoutVersion || '—',
                ZT.t('promptInspection.verdict.' + inspection.verdict)) + ' · ' + storedText(inspection)),
            inspection.errorReason ? el('div', {class: 'zt-fact', text: m('detail.error', inspection.errorReason)})
                : null, historyBlock(inspection));
        const again = P.button(m('detail.reinspect'), 'fa-sync-alt', 'secondary', {'data-pqa-action': 'reinspect'});
        again.addEventListener('click', async () => {
            again.disabled = true;
            try {
                await P.call(inspectionApi + '/packages/' + encodeURIComponent(packageId) + '/reinspect',
                    {method: 'POST'});
                P.notice('good', m('detail.reinspected'));
                await drawDetail();
            } catch (error) {
                P.notice('bad', m('detail.reinspectFailed'));
                again.disabled = false;
            }
        });
        return P.foot(card, again);
    }

    /** A line's state as the sealed prompt detail showed it: a mismatch, a finding not checked, matched, or none. */
    function lineState(line) {
        const findings = line.findings || [];
        if (findings.some(finding => finding.outcome === 'MISMATCH')) {
            return 'MISMATCH';
        }
        if (findings.length) {
            return 'UNVERIFIABLE';
        }
        return (line.matchedBy || []).length ? 'MATCHED' : null;
    }

    function lineWord(state) {
        return state === 'MATCHED' ? m('line.MATCHED') : m('finding.outcome.' + state);
    }

    /**
     * Every line of the user prompt, as the sealed prompt detail listed them: each with its state in words and colour,
     * and, opened, the checks that matched it and the findings on it. A prompt of more lines than a screen holds
     * starts folded, as the history does.
     */
    function promptLines(inspection) {
        const lines = inspection && inspection.lines ? inspection.lines : [];
        if (!lines.length) {
            return P.muted(m('detail.noLines'));
        }
        const states = lines.map(lineState);
        const count = state => states.filter(found => found === state).length;
        return el('details', {class: 'zt-item', 'data-form': 'prompt-lines', open: lines.length <= OPEN_LINES},
            el('summary', {class: 'zt-link', text: m('detail.lines', ZT.count(lines.length),
                ZT.count(count('MISMATCH')), ZT.count(count('UNVERIFIABLE')), ZT.count(count('MATCHED')))}),
            el('ul', {class: 'zt-rows'}, lines.map((line, index) => {
                const state = states[index];
                const findings = line.findings || [];
                return el('li', {class: 'zt-fact', 'data-line': line.number, 'data-state': state || 'NONE'},
                    el('details', {class: 'zt-item'},
                        el('summary', {class: 'flex items-start gap-3 cursor-pointer'},
                            el('span', {class: 'zt-fact-id', text: String(line.number)}),
                            state ? ZT.statusChip(LINE_STATUS[state], lineWord(state)) : null,
                            el('span', {class: 'zt-fact-value pv-wrap min-w-0', text: line.text})),
                        (line.matchedBy || []).length ? P.muted(m('detail.matchedBy',
                            line.matchedBy.map(checkName).join(', '))) : null,
                        ...(findings.length ? findings.map(finding => el('span', {class: 'zt-muted',
                            text: findingText(finding)})) : [P.muted(m('line.noFinding'))])));
            })));
    }

    function insideCard(detail) {
        const prompt = el('div', {class: 'zt-item', style: {gap: '0.75rem'}},
            P.muted(m('detail.system')), el('pre', {class: 'pv-text', tabindex: '0', text: detail.systemPrompt || '—'}),
            P.muted(m('detail.user')), el('pre', {class: 'pv-text', tabindex: '0', text: detail.userPrompt || '—'}),
            promptLines(detail.inspection));
        const facts = detail.facts.length ? el('ul', {class: 'zt-rows'}, detail.facts.map(fact => el('li',
            {class: 'zt-fact flex items-start gap-3', 'data-fact': fact.id},
            el('span', {class: 'zt-fact-id', text: fact.id}),
            el('span', {class: 'zt-item'}, el('span', {class: 'zt-fact-value', text: fact.label + ': ' + fact.value}),
                P.muted(m('detail.factBlock', fact.block || '—', ZT.count(fact.line))),
                ...fact.findings.map(finding => el('span', {class: 'zt-muted', text: findingText(finding)}))))))
            : P.emptyState(m('detail.noFacts'), 'fa-list');
        const hypothesis = detail.hypothesis ? ZT.t('zt.console.ui.decisions.hypothesis.' + detail.hypothesis)
            : m('detail.noHypothesis');
        const answer = el('div', {class: 'zt-item', style: {gap: '0.75rem'}},
            el('div', {class: 'zt-conclusion'}, actionChip(detail.action), el('strong', {class: 'min-w-0',
                style: {overflowWrap: 'anywhere'}, text: hypothesis})),
            el('div', {class: 'zt-fact', text: m('detail.cited', detail.citedFacts.length
                ? detail.citedFacts.join(', ') : '—')}),
            detail.reason ? el('figure', {class: 'zt-quote'}, el('figcaption', {text: m('detail.reason')}),
                el('blockquote', {text: detail.reason})) : null);
        return ZT.tabbedCard(m('detail.inside'), m('detail.insideAside'), [
            {label: m('detail.tab.prompt'), node: P.form('prompt-text', prompt)},
            {label: m('detail.tab.facts'), node: P.form('fact-rows', facts)},
            {label: m('detail.tab.answer'), node: P.form('answer-block', answer)}]);
    }

    function replayRow(replay) {
        return el('tr', {}, el('td', {class: 'zt-num', text: ZT.shortTime(replay.at)}),
            el('td', {class: 'zt-fill', title: replay.version || '—', text: replay.version || '—'}),
            el('td', {class: 'zt-cell-chips'}, replay.failure ? ZT.statusChip('BAD', m('replay.failedShort'))
                : actionChip(replay.action)),
            el('td', {class: 'zt-wide', text: replay.same == null ? '—' : m(replay.same ? 'replay.same' : 'replay.differs')}),
            el('td', {class: 'zt-num zt-wide', text: replay.elapsedMs != null ? ZT.seconds(replay.elapsedMs) : '—'}));
    }

    function replaysCard(detail, holder) {
        const body = el('tbody', {}, detail.replays.map(replayRow));
        const table = el('div', {class: 'modern-table zt-table-wrap'}, el('table', {class: 'zt-table'},
            el('caption', {class: 'zt-sr-only', text: m('replay.title')}),
            el('thead', {}, el('tr', {}, [[m('replay.at'), 'zt-num'], [m('column.version'), null],
                [m('column.action'), null], [m('replay.against'), 'zt-wide'], [m('replay.took'), 'zt-num zt-wide']]
                .map(([label, cls]) => el('th', {scope: 'col', class: cls, text: label})))), body));
        const empty = P.emptyState(m('replay.none'), 'fa-redo');
        table.hidden = !detail.replays.length;
        empty.hidden = detail.replays.length > 0;
        const card = ZT.card(m('replay.title'), m('replay.aside'), holder, P.form('replay-table', table), empty);
        const replay = P.button(m('replay.run'), 'fa-redo', 'refresh', {'data-pqa-action': 'replay'});
        replay.addEventListener('click', () => replayDecision(detail, holder, body, table, empty));
        const promote = P.button(m('promote.run'), 'fa-upload', 'secondary', {'data-pqa-action': 'promote-foot'});
        promote.addEventListener('click', () => promoteDecision(detail));
        return P.foot(card, replay, promote, P.muted(m('replay.note')));
    }

    /** The replay's answer as the sealed prompt detail showed it: integrity, action, reasons, model, time, baselines. */
    function replayResult(answer) {
        const result = answer.result || {};
        const telemetry = result.telemetry || {};
        const codes = (result.reasonCodes || []).map(code => [code.code, code.fact].filter(Boolean).join(' '))
            .join('; ');
        const rows = [[m('replay.integrity'), m('replay.integrity.' + answer.integrity)],
            [m('column.action'), result.action ? ZT.t('zt.console.ui.action.' + result.action) : null],
            [m('detail.reason'), result.reason], [m('replay.codes'), codes],
            [m('detail.model'), telemetry.providerResponseModel],
            [m('replay.took'), result.elapsedMs != null ? ZT.seconds(result.elapsedMs) : null],
            [m('replay.baselines'), m('replay.baselines.' + answer.baselines)],
            [m('replay.failure'), result.failure]];
        (result.secondPasses || []).forEach(pass => rows.push([m('replay.secondPass', pass.requestedModel),
            [pass.action, pass.failure].filter(Boolean).join(' - ')]));
        return el('div', {class: 'zt-result-rows', 'data-form': 'replay-result'}, rows.filter(([, value]) => value != null
            && value !== '').map(([label, value]) => el('div', {class: 'zt-result-row'},
            el('span', {class: 'zt-result-name', text: label}),
            el('span', {class: 'zt-result-value pv-wrap', text: String(value)}))));
    }

    async function replayDecision(detail, holder, body, table, empty) {
        let bundles = [];
        try {
            bundles = await P.call(replayApi + '/replay-bundles');
        } catch (error) {
            P.notice('bad', m('replay.unavailable'));
            return;
        }
        const version = el('select', {class: 'modern-select', name: 'bundleVersion'},
            (bundles || []).map(bundle => el('option', {value: bundle, text: bundle})));
        if (detail.version && (bundles || []).includes(detail.version)) {
            version.value = detail.version;
        }
        const models = el('input', {type: 'text', class: 'modern-input', name: 'secondPassModels',
            placeholder: m('replay.modelsHint')});
        const asked = await P.dialog({title: m('replay.confirmTitle'),
            rows: [[m('column.who'), ZT.time(detail.capturedAt) + ' · ' + (detail.userId || '—')],
                [m('replay.original'), detail.action ? ZT.t('zt.console.ui.action.' + detail.action) : '—']],
            content: [el('div', {class: 'zt-filter-grid'}, P.field(m('column.version'), version),
                P.field(m('replay.models'), models)), P.muted(m('replay.confirm'))],
            confirmLabel: m('replay.run'), cancelLabel: m('dialog.cancel'), icon: 'fa-redo',
            check: () => Boolean(version.value)});
        if (!asked) {
            return;
        }
        const secondPassModels = models.value.split(',').map(model => model.trim()).filter(Boolean);
        holder.replaceChildren(P.muted(m('replay.running')));
        try {
            const answer = await P.call(replayApi + '/packages/' + encodeURIComponent(detail.packageId) + '/replay',
                {method: 'POST', body: {bundleVersion: version.value, secondPassModels}});
            holder.replaceChildren(replayResult(answer));
            const result = answer.result || {};
            body.prepend(replayRow({at: new Date().toISOString(), version: version.value, action: result.action,
                same: result.action && detail.action ? result.action === detail.action : null,
                elapsedMs: result.elapsedMs, failure: result.failure}));
            table.hidden = false;
            empty.hidden = true;
        } catch (error) {
            holder.replaceChildren();
            P.notice('bad', m(error.status === 503 ? 'replay.unavailable' : 'replay.failed'));
        }
    }

    /** The right answer of the decision as a labelled case; a decision that is not sealed is refused. */
    async function promoteDecision(detail) {
        // Nothing says yet whether the decision was right, so its action is shown and not chosen.
        const answer = global.PQA_CASE_ANSWER.fields({});
        const asked = await P.dialog({title: m('promote.title'),
            rows: [[m('column.who'), ZT.time(detail.capturedAt) + ' · ' + (detail.userId || '—')],
                [m('replay.original'), detail.action ? ZT.t('zt.console.ui.action.' + detail.action) : '—']],
            content: [global.PQA_CASE_ANSWER.privacyNotice(), answer.node, P.muted(m('promote.note'))],
            confirmLabel: m('promote.run'), cancelLabel: m('dialog.cancel'), icon: 'fa-upload',
            check: answer.check});
        if (!asked) {
            return;
        }
        try {
            const done = await P.call(api + '/' + encodeURIComponent(detail.packageId) + '/case'
                + P.query({scope: ZT.query().get('scope')}), {method: 'POST', body: answer.read()});
            P.notice('good', m('promote.done'), global.PQA_CASE_ANSWER.doneLines(done));
        } catch (error) {
            P.notice('bad', m('promote.failed'), [global.PQA_CASE_ANSWER.refusal(error.body)]);
        }
    }

    function crumbs(detail) {
        const title = document.getElementById('pv-title');
        const node = el('nav', {class: 'pv-crumbs', id: 'pv-crumbs', 'aria-label': m('crumbs')},
            el('a', {class: 'zt-link', href: P.scoped(pages), text: m('title')}),
            el('span', {class: 'zt-muted', text: ' › ' + (detail ? ZT.time(detail.capturedAt) + ' · '
                + (detail.userId || '—') : m('detail.notFound'))}));
        const known = document.getElementById('pv-crumbs');
        if (known) {
            known.replaceWith(node);
        } else {
            title.before(node);
        }
    }

    async function drawDetail() {
        let detail;
        try {
            detail = await P.call(api + '/' + encodeURIComponent(packageId));
        } catch (error) {
            crumbs(null);
            band.replaceChildren(P.muted(error.status === 404 ? m('detail.notFound') : ''));
            if (error.status === 404) {
                content.replaceChildren(P.emptyState(m('detail.notFound'), 'fa-stamp'));
            } else {
                ZT.failed(content, error);
            }
            return;
        }
        crumbs(detail);
        band.replaceChildren(...[actionChip(detail.action),
            el('span', {text: m('band.version', detail.version || '—')}),
            el('span', {text: m('band.sealedAt', ZT.time(detail.capturedAt))}),
            detail.stage === 'SHADOW' ? el('span', {class: 'zt-band-note', text: m('band.shadow')}) : null,
            detail.requestId ? P.link('/contexa/admin/zero-trust/decisions/request/'
                + encodeURIComponent(detail.requestId), m('band.decision')) : null,
            ZT.info(m('band.note'))].filter(Boolean));
        const replay = P.button(m('replay.run'), 'fa-redo', 'refresh', {'data-pqa-action': 'replay-top'});
        const promote = P.button(m('promote.run'), 'fa-upload', 'primary', {'data-pqa-action': 'promote'});
        const holder = el('div', {class: 'zt-item'});
        const replays = replaysCard(detail, holder);
        replay.addEventListener('click', () => replays.querySelector('[data-pqa-action="replay"]').click());
        promote.addEventListener('click', () => promoteDecision(detail));
        root.querySelector('.zt-toolbar').replaceChildren(replay, promote);
        content.replaceChildren(P.grid(P.span(decisionCard(detail), 8), P.span(wholeCard(detail), 4)),
            P.grid(P.span(insideCard(detail), 12)), P.grid(P.span(replays, 12)));
    }

    if (packageId) {
        // A decision is no period: the band holds what it is, without the period buttons.
        document.getElementById('zt-period').hidden = true;
        drawDetail();
    } else {
        startList();
    }
})(window);
