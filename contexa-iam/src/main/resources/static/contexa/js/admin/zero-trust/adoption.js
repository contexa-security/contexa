/*
 * Zero Trust console, adoption: "can we move to ENFORCE?". Drawn as the admin
 * dashboard draws: four key cards (the verdict of the SHADOW trial, the criteria met, what enforcing would have
 * stopped and the accounts it would have blocked), then the verdict in words beside the criteria's ring, each criterion
 * against its recommended bound, the days of the trial beside the burden it would have put on the users, and the mode
 * history. The bounds are recommendations, not guarantees; the operator who read them changes the mode here, asked first
 * as the system settings ask (mode-confirm.js). A caption is a tooltip.
 */
(function (ZT) {
    'use strict';

    const {t, el} = ZT;
    const P = 'zt.console.ui.adoption.';
    const PAGES = '/contexa/admin/zero-trust';
    const SETTINGS = '/contexa/admin/system-settings';
    /** The axis of an open-ended bar reaches past the larger of value and bound, so both stay inside the track. */
    const HEADROOM = 1.25;
    const STOPPED = ['CHALLENGE', 'ESCALATE', 'BLOCK'];
    /**
     * An unmet criterion opens the screen that shows what holds it back; the period is the SHADOW trial's.
     */
    const CRITERION_SCREENS = {modelDecided: '/trust', modelLess: '/trust', baselineEstablished: '/trust',
        reviewValid: '/decisions?view=review', allowedMissed: '/trust', burdenP95: '/impact', userWaitP95: '/operations',
        businessContext: '/trust'};

    function known(key, fallback) {
        const text = t(key);
        return text === key ? fallback : text;
    }

    function grid(...cards) {
        return el('div', {class: 'zt-grid'}, cards);
    }

    function span(card, columns) {
        card.classList.add('zt-span-' + columns);
        return card;
    }

    function link(href, text) {
        return el('a', {class: 'zt-link', href, text});
    }

    function foot(...children) {
        return el('div', {class: 'zt-card-foot'}, children);
    }

    function statusColor(status) {
        switch (status) {
            case 'MET':
                return ZT.COLORS.GOOD;
            case 'UNMET':
                return ZT.COLORS.BAD;
            case 'INSUFFICIENT':
                return ZT.COLORS.WARN;
            default:
                return ZT.COLORS.ACCENT;
        }
    }

    // ----- the recommended bounds, read from the server's threshold strings -----

    /** ">=0.95" -> 0.95, "<=0.05" -> 0.05, "3.0" -> 3, "10000" -> 10000; null when there is none. */
    function bound(threshold) {
        if (threshold == null) {
            return null;
        }
        const value = parseFloat(String(threshold).replace(/^[<>]=/, ''));
        return Number.isFinite(value) ? value : null;
    }

    /** "14d/5000" -> [14, 5000]; "0.9/30" -> [0.9, 30]. */
    function pair(threshold, separator) {
        const parts = String(threshold || '').split(separator).map(part => parseFloat(part));
        return parts.length === 2 && parts.every(Number.isFinite) ? parts : [null, null];
    }

    function openMax(value, limit) {
        return Math.max(value || 0, limit || 0) * HEADROOM;
    }

    /**
     * One criterion as the table shows it: its name, its recommended bound in words, its current value in words and
     * its bar (value, axis, mark at the bound).
     */
    function view(criterion, adoption) {
        const current = criterion.current || {};
        const value = current.value;
        const name = known(P + 'criterion.' + criterion.key, current.label || criterion.key);
        const shown = ZT.metricText(current);
        switch (criterion.key) {
            case 'observed': {
                const [days, decisions] = pair(criterion.threshold, 'd/');
                return {name, bound: t(P + 'threshold.observed', ZT.count(days), ZT.count(decisions)),
                    text: t(P + 'current.observed', ZT.count(adoption.observedDays), ZT.count(value)),
                    bar: {value, max: openMax(value, decisions), mark: decisions}};
            }
            case 'modelDecided':
            case 'modelLess':
            case 'baselineEstablished': {
                const limit = bound(criterion.threshold);
                const atLeast = String(criterion.threshold || '').startsWith('>=');
                return {name, bound: t(P + (atLeast ? 'threshold.atLeast' : 'threshold.atMost'), ZT.percent(limit)),
                    text: shown, bar: {value, max: 1, mark: limit}};
            }
            case 'reviewValid': {
                const [lower, sample] = pair(criterion.threshold, '/');
                return {name, bound: t(P + 'threshold.reviewValid', ZT.percent(lower), ZT.count(sample)),
                    text: value == null ? shown : t(P + 'current.reviewValid', ZT.percent(value),
                        ZT.count(current.denominator)),
                    bar: {value, max: 1, mark: lower}};
            }
            case 'allowedMissed':
                return {name, bound: t(P + 'threshold.allowedMissed'), text: value == null ? shown
                    : t(P + 'current.reviewValid', ZT.percent(value), ZT.count(current.denominator)),
                bar: {value, max: 1, mark: null}};
            case 'burdenP95': {
                const limit = bound(criterion.threshold);
                return {name, bound: t(P + 'threshold.burden', ZT.metricText({value: limit, unit: 'PER_USER_WEEK'})),
                    text: value == null ? shown : t(P + 'current.perWeek', shown),
                    bar: {value, max: openMax(value, limit), mark: limit}};
            }
            case 'userWaitP95': {
                const limit = bound(criterion.threshold);
                return {name, bound: t(P + 'threshold.userWait', ZT.seconds(limit)), text: shown,
                    bar: {value, max: openMax(value, limit), mark: limit}};
            }
            case 'businessContext':
                return {name, bound: t(P + 'threshold.info'), text: shown, bar: {value, max: 1, mark: null}};
            default:
                return {name, bound: criterion.threshold || '—', text: shown,
                    bar: {value, max: openMax(value, bound(criterion.threshold)), mark: bound(criterion.threshold)}};
        }
    }

    // ----- the four key cards -----

    const VERDICT_TONES = {ENFORCING: 'green', RECOMMENDED: 'green', CONDITIONS_UNMET: 'amber', DATA_INSUFFICIENT: 'red'};

    function keyCards(adoption, weighed) {
        const verdict = adoption.verdict || 'DATA_INSUFFICIENT';
        const met = weighed.filter(criterion => criterion.status === 'MET').length;
        const unmet = weighed.filter(criterion => criterion.status === 'UNMET').length;
        const insufficient = weighed.filter(criterion => criterion.status === 'INSUFFICIENT').length;
        const would = adoption.wouldHave || {};
        return ZT.kpiRow(
            ZT.kpi({tone: VERDICT_TONES[verdict] || 'indigo', icon: 'fa-flag-checkered', label: t(P + 'kpi.verdict'),
                value: t('zt.console.ui.status.' + verdict), sub: observation(adoption),
                title: t(P + 'verdict.recommendation')}),
            ZT.kpi({tone: 'indigo', icon: 'fa-tasks', label: t(P + 'gauge.title'),
                value: t(P + 'gauge.centre', met, weighed.length),
                sub: t(P + 'kpi.criteriaSub', ZT.count(unmet), ZT.count(insufficient))}),
            ZT.kpi({tone: 'purple', icon: 'fa-hand-paper', label: t(P + 'kpi.stopped'),
                value: would.stopped == null ? null : ZT.count(would.stopped + followed(would)),
                sub: t(P + 'kpi.stoppedSub', ZT.count(would.stopped || 0), ZT.metricText(would.followed || {})),
                title: t(P + 'kpi.stoppedDefinition') + ' ' + t(P + 'wouldHave.followed') + ': '
                    + t(P + 'wouldHave.followedDefinition'), href: trialUrl(adoption, 'STOPPED')}),
            ZT.kpi({tone: 'red', icon: 'fa-user-lock', label: t(P + 'wouldHave.blockedAccounts'),
                value: would.blockedAccounts == null ? null : ZT.count(would.blockedAccounts),
                sub: t(P + 'links.shadowBlocks', ZT.count(would.blocks || 0)), href: trialUrl(adoption, 'BLOCK'),
                title: t(P + 'wouldHave.blockedAccountsDefinition')}));
    }

    /** The requests a standing block would have stopped, 0 where they are not counted (a tenant is chosen). */
    function followed(would) {
        return would.followed && would.followed.value != null ? would.followed.value : 0;
    }

    // ----- the verdict and the change of the mode -----

    function observation(adoption) {
        if (!adoption.observedSince) {
            return t(P + 'notObserved');
        }
        // The trial that is over says when it ended: what came after it is not weighed.
        return adoption.observedUntil
            ? t(P + 'observedBefore', ZT.count(adoption.observedDays), ZT.day(adoption.observedSince),
                ZT.day(adoption.observedUntil))
            : t(P + 'observing', ZT.count(adoption.observedDays), ZT.day(adoption.observedSince));
    }

    /** The record of a change is written behind the answer: the screen is drawn again once the history holds it. */
    async function recorded(target) {
        for (let tries = 0; tries < 5; tries += 1) {
            const history = (await ZT.load('/adoption')).modeHistory || [];
            if (history.length && history[0].to === target) {
                return;
            }
            await new Promise(done => window.setTimeout(done, 400));
        }
    }

    function changeMode(adoption, target, button) {
        // The mode applies to every tenant: the figures of one tenant are not what the change is weighed by.
        window.ContexaModeConfirm.open({from: adoption.header.mode, to: target, focus: button,
            adoption: adoption.header.tenant ? null : adoption,
            save: async reason => {
                const data = document.getElementById('zt-console').dataset;
                const response = await fetch(SETTINGS + '/mode', {method: 'POST', credentials: 'same-origin',
                    headers: {'Content-Type': 'application/json', Accept: 'application/json',
                        [data.csrfHeader || 'X-CSRF-TOKEN']: data.csrfToken || ''},
                    body: JSON.stringify({mode: target, reason})});
                const answer = await response.json().catch(() => null);
                if (!response.ok) {
                    throw new Error(answer && answer.message ? answer.message : window.ContexaModeConfirm.failed());
                }
                await recorded(target);
                await redraw();
                window.showToast(t(P + 'switch.done.' + target), 'success');
            }});
    }

    /** The verdict in words; what is not met is told apart from what has too little data to weigh. */
    function verdictText(adoption, verdict) {
        if (verdict !== 'CONDITIONS_UNMET') {
            return t(P + 'verdict.' + verdict);
        }
        const [unmet, insufficient] = ['UNMET', 'INSUFFICIENT'].map(status =>
            (adoption.criteria || []).filter(criterion => criterion.status === status).length);
        return unmet && insufficient ? t(P + 'verdict.CONDITIONS_UNMET.both', ZT.count(unmet), ZT.count(insufficient))
            : unmet ? t(P + 'verdict.CONDITIONS_UNMET', ZT.count(unmet))
                : t(P + 'verdict.CONDITIONS_UNMET.insufficient', ZT.count(insufficient));
    }

    /** What the trial says of the change, and the change itself: from SHADOW to ENFORCE, from any other mode to SHADOW. */
    function verdictPart(adoption) {
        const verdict = adoption.verdict || 'DATA_INSUFFICIENT';
        const target = adoption.header && adoption.header.mode === 'SHADOW' ? 'ENFORCE' : 'SHADOW';
        const change = el('button', {type: 'button', 'data-zt': 'mode-switch',
            class: target === 'ENFORCE' ? 'modern-btn-primary' : 'modern-btn-secondary'},
        el('i', {class: 'fas fa-exchange-alt', 'aria-hidden': 'true'}), t(P + 'switch.' + target));
        change.addEventListener('click', () => changeMode(adoption, target, change));
        return [el('div', {class: 'zt-verdict-line'}, el('div', {class: 'zt-verdict-line-text'}, ZT.statusChip(verdict),
                el('p', {text: verdictText(adoption, verdict)})),
            el('div', {class: 'zt-verdict-line-act'}, change)),
            // The trial counts from the change of the prompt version or the model
            adoption.versionChange ? el('div', {class: 'zt-warning', text: t(P + 'verdict.versionChange',
                ZT.time(adoption.versionChange.since), ZT.count(adoption.versionChange.earlierDecisions))}) : null];
    }

    // ----- the criteria against their recommended bounds -----

    function criteriaCard(adoption) {
        const order = ['UNMET', 'INSUFFICIENT', 'MET', 'INFO'];
        // What is left to do first, in the order of the server among the same status
        const criteria = (adoption.criteria || []).slice().sort((one, other) => order.indexOf(one.status) - order.indexOf(other.status));
        const table = el('div', {class: 'zt-criteria'});
        ['name', 'bar', 'current', 'status'].forEach(key => table.append(el('span', {class: 'zt-muted'
            + (key === 'current' ? ' zt-num' : ''), text: t(P + 'criteria.head.' + key)})));
        criteria.forEach(criterion => {
            const shown = view(criterion, adoption);
            const current = criterion.current || {};
            const reason = current.value == null && current.noDataReason ? ZT.reason(current.noDataReason) : null;
            table.append(
                el('span', {title: reason ? shown.name + ' · ' + reason : shown.name}, el('div', {}, shown.name,
                    criterion.status === 'UNMET' || criterion.status === 'INSUFFICIENT' ? criterionLink(criterion) : null),
                    el('div', {class: 'zt-muted', text: criterion.status === 'INFO' ? shown.bound
                        : t(P + 'criteria.recommended', shown.bound), title: shown.bound})),
                el('span', {}, ZT.bar(shown.bar.value, shown.bar.max, {mark: shown.bar.mark,
                    color: statusColor(criterion.status), label: shown.name + ' ' + shown.text + ' / ' + shown.bound})),
                el('span', {class: 'zt-num', text: shown.text, title: shown.text}),
                el('span', {}, ZT.statusChip(criterion.status)));
        });
        const card = ZT.card(t(P + 'verdict.title'), observation(adoption), ...verdictPart(adoption),
            criteria.length ? table : ZT.empty('NO_DECISIONS'));
        card.append(foot(link(PAGES + '/decisions?view=review', t(P + 'links.review')), link(SETTINGS, t(P + 'links.bounds'))));
        return ZT.withTip(card, t(P + 'verdict.recommendation') + ' ' + t(P + 'criteria.note'));
    }

    /** The "›" of an unmet criterion, to the screen that explains it (none for the observation itself). */
    function criterionLink(criterion) {
        const screen = CRITERION_SCREENS[criterion.key];
        return screen ? [' ', el('a', {class: 'zt-link', href: ZT.keepPeriod(PAGES + screen), text: '›',
            'aria-label': t(P + 'criteria.open', known(P + 'criterion.' + criterion.key, criterion.key))})] : null;
    }

    // ----- what SHADOW would have stopped -----

    function trendCard(adoption) {
        const days = adoption.trend || [];
        const box = el('div');
        const total = days.reduce((sum, point) => sum + point.challenge + point.escalate + point.block, 0);
        const hasData = total > 0;
        const datasets = STOPPED.map(action => ({
            label: t('zt.console.ui.action.' + action),
            data: days.map(point => point[action.toLowerCase()]),
            backgroundColor: ZT.COLORS[action],
            stack: 'stopped'
        }));
        ZT.chart(box, 'm', {
            type: 'bar',
            data: {labels: days.map(point => ZT.day(point.day)), datasets},
            axes: {x: {stacked: true}, y: {stacked: true}, yFormat: ZT.compact},
            label: t(P + 'trend.label', ZT.count(days.length), ZT.count(total))
        }, hasData, 'NO_DECISIONS');
        const shares = days.map(point => point.baselineEstablished);
        const present = shares.filter(share => share != null);
        const baseline = present.length >= 2 ? el('div', {class: 'zt-item'},
            el('div', {class: 'zt-reason-head'}, el('span', {class: 'zt-reason-name', text: t(P + 'trend.baseline')}),
                el('span', {class: 'zt-reason-value', text: t(P + 'trend.baselineChange', ZT.percent(present[0], 0),
                    ZT.percent(present[present.length - 1], 0))})),
            ZT.sparkline(shares, {min: 0, max: 1, color: ZT.COLORS.GOOD,
                label: t(P + 'trend.baseline')})) : null;
        return ZT.card(ZT.title(P + 'trend.title'), t(P + 'trend.aside', ZT.count(total)),
            hasData ? ZT.legend(STOPPED.map(action => ({label: t('zt.console.ui.action.' + action),
                color: ZT.COLORS[action]}))) : null,
            box, baseline);
    }

    /** The decisions of the trial with the action, in the decision list of the trial's period. */
    function trialUrl(adoption, action) {
        const params = new URLSearchParams({mode: 'SHADOW', action});
        const period = adoption.header && adoption.header.period;
        if (period && period.from) {
            // The trial's own period from the moment it starts (the list reads it from that hour, as the
            // number counts it) to its end, or to now while it goes on.
            params.set('period', 'custom');
            params.set('from', String(period.from));
            if (adoption.observedUntil) {
                params.set('to', String(period.to));
            }
        }
        if (adoption.header && adoption.header.tenant) {
            params.set('tenant', adoption.header.tenant);
        }
        return PAGES + '/decisions?' + params.toString();
    }

    function wouldHaveCard(adoption) {
        const would = adoption.wouldHave || {};
        const count = (key, value) => ({label: t(P + 'wouldHave.' + key), value: value == null ? '—' : ZT.count(value),
            title: t(P + 'wouldHave.' + key + 'Definition')});
        const median = would.burdenMedianPerWeek || {};
        const top = would.burdenP95PerWeek || {};
        return ZT.card(t(P + 'wouldHave.title'), t(P + 'wouldHave.aside'), ZT.valueRows([count('users', would.users),
            {label: median.label || '', value: ZT.metricText(median), title: median.description || null},
            {label: top.label || t(P + 'wouldHave.burdenP95', ''), value: ZT.metricText(top),
                title: top.description || null}]));
    }

    // ----- the mode history -----

    function modeName(mode) {
        return mode ? known(P + 'mode.' + mode, mode) : t(P + 'mode.unknown');
    }

    function historyCard(adoption) {
        const history = adoption.modeHistory || [];
        const body = history.length ? ZT.valueRows(history.map(change => {
            // The change with the reason its operator gave
            const text = t(P + 'history.change', modeName(change.from), modeName(change.to), change.by || '—')
                + (change.reason ? ' · ' + t(P + 'history.reason', change.reason) : '');
            return {label: text, title: text, value: ZT.time(change.at)};
        })) : ZT.emptyNote(t(P + 'history.none'));
        const card = ZT.card(t(P + 'history.title'), history.length ? t(P + 'history.aside', ZT.count(history.length))
            : null, body);
        card.append(foot(link(SETTINGS, t(P + 'links.settings'))));
        return ZT.withTip(card, t(P + 'history.note'));
    }

    // ----- the AI monitor's past measuring windows -----

    function pastWindowsCard(windows) {
        // [key, class]: a phone keeps the window, its decisions and its failure rate
        const head = el('tr', {}, [['span', null], ['decisions', 'zt-num'], ['failureRate', 'zt-num'],
            ['timeoutRate', 'zt-num zt-wide'], ['p95', 'zt-num zt-wide'], ['recommendation', 'zt-wide']]
            .map(([key, kind]) => el('th', {scope: 'col', class: kind, text: t(P + 'past.column.' + key)})));
        const rows = windows.map(past => {
            const when = t(P + 'past.span', ZT.time(past.startedAt), ZT.time(past.endedAt));
            const closed = t(P + 'past.closed', past.closedBy || '—', past.reason || '—');
            return el('tr', {}, el('td', {class: 'zt-fill', title: when + ' · ' + closed, text: when}),
                el('td', {class: 'zt-num', text: ZT.count(past.decisions)}),
                el('td', {class: 'zt-num', text: ZT.percent(past.failureRate)}),
                el('td', {class: 'zt-num zt-wide', text: ZT.percent(past.timeoutRate)}),
                el('td', {class: 'zt-num zt-wide', text: past.p95LatencyMs == null ? '—'
                    : ZT.seconds(past.p95LatencyMs)}),
                el('td', {class: 'zt-wide', text: known(P + 'past.recommendation.' + past.recommendation,
                    t(P + 'past.recommendation.other'))}));
        });
        return ZT.withTip(ZT.card(t(P + 'past.title'), t(P + 'past.aside', ZT.count(windows.length)),
            el('div', {class: 'modern-table zt-table-wrap'}, el('table', {class: 'zt-table'}, el('thead', {}, head),
                el('tbody', {}, rows)))), t(P + 'past.note'));
    }

    function render(content, adoption) {
        const criteria = adoption.criteria || [];
        const weighed = criteria.filter(criterion => criterion.status !== 'INFO');
        const windows = adoption.pastWindows || [];
        content.append(
            keyCards(adoption, weighed),
            criteriaCard(adoption),
            grid(span(trendCard(adoption), 8), span(wouldHaveCard(adoption), 4)),
            historyCard(adoption));
        if (windows.length) {
            content.append(pastWindowsCard(windows));
        }
    }

    const redraw = ZT.start('/adoption', render);
})(window.ZT);
