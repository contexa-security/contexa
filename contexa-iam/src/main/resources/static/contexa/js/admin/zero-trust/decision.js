/*
 * Zero Trust console, one decision (the detail): the conclusion first, then its grounds, then the
 * raw records. (1) the reasons the model cited with the facts' values and its own sentence, (2) the explanations it
 * weighed, (3) the comparison with the usual, (4) what it did not know, (5) what came of it, (6) where the time went
 * and the records behind it; and the administrator's evaluation.
 */
(function (ZT) {
    'use strict';

    const {t, el} = ZT;
    const P = 'zt.console.ui.decision.';
    /** The parts of the confirmation and of the answer of a case, when their scripts are here. */
    const PARTS = window.PQA;
    const ANSWER = window.PQA_CASE_ANSWER;
    const D = 'zt.console.ui.decisions.';
    const O = 'zt.console.ui.operations.';
    const PAGES = '/contexa/admin/zero-trust';
    const AUDIT = '/contexa/admin/security-monitor/';
    const EVIDENCE = '/contexa/admin/prompt-inspection/packages/';
    const VERSIONS = '/contexa/admin/prompt-quality/versions/';
    /** The stages of one decision in the order they run; the user's wait is shown apart (it spans them). */
    const STAGES = ['QUEUE', 'PREPARE', 'RAG', 'MODEL', 'PARSE', 'PERSIST'];
    const REASONS = ['OVERREACTION', 'FACTS_WRONG', 'MISSED_SIGNAL', 'OTHER'];
    /** The most characters an evaluation's note keeps (the server's bound). */
    const NOTE_LIMIT = 1024;

    const root = document.getElementById('zt-console');
    const content = document.getElementById('zt-content');
    const band = document.getElementById('zt-band');
    const observationId = root ? root.dataset.observationId || '' : '';
    const path = '/decisions/' + encodeURIComponent(observationId);

    function known(key, fallback) {
        const text = t(key);
        return text === key ? fallback : text;
    }

    function muted(text) {
        return el('div', {class: 'zt-muted', text});
    }

    function grid(...cards) {
        return el('div', {class: 'zt-grid'}, cards);
    }

    function span(card, columns) {
        card.classList.add('zt-span-' + columns);
        return card;
    }

    function actionLabel(action) {
        return action ? t('zt.console.ui.action.' + action) : '—';
    }

    function hypothesisLabel(id) {
        return known(D + 'hypothesis.' + id, id);
    }

    // ----- the band: back to the list, the request, its time, its mode and who acted -----

    function drawBand(detail) {
        band.replaceChildren(...[
            el('a', {class: 'zt-link', href: PAGES + '/decisions', text: t(P + 'band.back')}),
            el('span', {text: t(P + 'band.request', detail.requestId || '—')}),
            el('span', {text: ZT.time(detail.createdAt)}),
            detail.mode ? el('span', {class: 'status-badge zt-mode', 'data-mode': detail.mode, text: t(P + 'band.mode', detail.mode)})
                : null,
            detail.actor ? el('span', {text: known(D + 'actor.' + detail.actor, detail.actor)}) : null].filter(Boolean));
        if (detail.mode === 'SHADOW') {
            band.append(el('span', {class: 'zt-band-note', text: t('zt.console.ui.band.shadow')}));
        }
        // The standalone warning, as the band of every console screen
        if (detail.standalone) {
            band.append(el('span', {class: 'zt-warning', role: 'note', text: t('zt.console.ui.band.standalone')}));
        }
    }

    // ----- the conclusion and its chips -----

    /** What the model proposed: nothing where the engine decided without an answer of the model. */
    function proposedText(detail) {
        if (detail.source === 'MODEL_LESS') {
            return t(P + 'chip.noProposal');
        }
        if (!detail.proposedAction || !detail.source) {
            return '—';
        }
        return detail.proposedAction === detail.action ? t(P + 'chip.proposedSame') : actionLabel(detail.proposedAction);
    }

    function sourceText(detail) {
        const source = known(D + 'source.' + detail.source, detail.source);
        return detail.cause ? t(P + 'chip.sourceCause', source, ZT.causeName(detail.cause))
            : source;
    }

    function conclusionCard(detail, parts) {
        const subject = [detail.user, detail.resource,
            detail.resourceClass ? known(D + 'resourceClass.' + detail.resourceClass, detail.resourceClass) : null]
            .filter(Boolean).join(' · ');
        parts.conclusion = el('p', {class: 'zt-summary-main', text: detail.conclusion || '—'});
        const facts = [
            [t(P + 'fact.proposed'), proposedText(detail)],
            [t(P + 'fact.source'), detail.source ? sourceText(detail) : '—'],
            [t(P + 'fact.timing'), detail.timing ? known(D + 'timing.' + detail.timing, detail.timing) : '—'],
            [t(P + 'fact.total'), ZT.seconds(detail.totalMs)],
            [t(P + 'fact.bundle'), t(P + 'fact.bundleValue', detail.bundle || '—', detail.model || '—')]];
        // Words from the data can be long: each value keeps to its line and shows the whole in its title.
        const grid = el('div', {class: 'zt-facts'}, facts.map(([name, value], index) => el('div', {class: 'zt-facts-item'},
            el('span', {class: 'zt-facts-name', text: name}), index === facts.length - 1 && detail.bundleNumber != null
                // the version the decision ran opens its version screen
                ? el('a', {class: 'zt-facts-value zt-link', href: VERSIONS + encodeURIComponent(detail.bundleNumber),
                    text: value, title: value})
                : el('span', {class: 'zt-facts-value', text: value, title: value}))));
        return ZT.card(t(P + 'conclusion.title'), subject || null,
            el('div', {class: 'zt-conclusion'}, ZT.chip(detail.action, t(P + 'chip.final', actionLabel(detail.action))),
                el('div', {class: 'zt-summary'}, parts.conclusion)),
            stateChips(detail), grid, sameRequest(detail), breaches(detail));
    }

    /** Where the decision ended, the first analysis or the second, and whether its request was asked about again. */
    function stateChips(detail) {
        const again = detail.attempt === 'AGAIN'
            ? (detail.source === 'MODEL_LESS' ? 'attempt.AGAIN_FAILED' : 'attempt.AGAIN') : null;
        const chips = [detail.stage ? known(P + 'stage.' + detail.stage, detail.stage) : null, again ? t(P + again) : null]
            .filter(Boolean).map(text => ZT.statusChip('INFO', text));
        return chips.length ? el('div', {class: 'zt-toolbar'}, chips) : null;
    }

    function otherText(other) {
        return [other.source === 'MODEL_LESS' ? known(D + 'source.MODEL_LESS', other.source) : null,
            actionLabel(other.action)].filter(Boolean).join(' · ');
    }

    /**
     * The other judgements of the same request, each opening its own record: a request the model did not answer is
     * asked about again, and the answer is the decision that applied from then on.
     */
    function sameRequest(detail) {
        const others = detail.sameRequest || [];
        if (!others.length) {
            return null;
        }
        return el('div', {class: 'zt-item', 'data-zt': 'same-request'}, muted(t(P + 'sameRequest.title')),
            others.map(other => el('a', {class: 'zt-link',
                href: PAGES + '/decisions/' + encodeURIComponent(other.observationId),
                text: [ZT.time(other.createdAt), known(P + 'attempt.' + other.attempt, other.attempt),
                    otherText(other)].filter(Boolean).join(' · ') + ' ›'})));
    }

    /**
     * The decision rules the answer of the model that was kept does not follow, each in
     * words with the analysis that broke it; the record keeps the rule as the response check named it.
     */
    function breaches(detail) {
        const kept = detail.ruleBreaches || [];
        if (!kept.length) {
            return null;
        }
        const items = kept.map(breach => {
            // the codes the screen has words for; a rule of none of them reads as a decision rule
            const named = (breach.codes || []).map(code => known(P + 'breach.rule.' + code, null)).filter(Boolean);
            const rules = (named.length ? named : [t(P + 'breach.rule.OTHER')]).join(', ');
            const layer = known(P + 'breach.layer.' + String(breach.layer || '').toUpperCase(), breach.layer || '—');
            return el('div', {title: breach.rule || '', text: t(P + 'breach.item', layer, rules)});
        });
        return el('div', {class: 'zt-warning', role: 'note'}, el('div', {text: t(P + 'breach.title')}), items,
            detail.inReview ? el('div', {'data-zt': 'in-review', text: t(P + 'breach.queued')}) : null);
    }

    /** The model's own sentence, marked as its words; the engine's is never shown as the model's. */
    function modelWords(text) {
        if (!text) {
            return null;
        }
        return el('figure', {class: 'zt-quote'}, el('figcaption', {text: t(P + 'modelWords')}),
            el('blockquote', {text: t(P + 'quote', text)}));
    }

    /**
     * The engine's part in the decision, in words made of who set the action and why; the sentence the engine
     * wrote stays its record, in the title.
     */
    function engineWords(detail) {
        if (!detail.engineReason || !detail.source) {
            return null;
        }
        const cause = detail.cause ? ZT.causeName(detail.cause) : '—';
        const source = detail.source === 'MODEL_LESS' || detail.source === 'ENGINE_CHANGED' ? detail.source : 'MODEL';
        return el('figure', {class: 'zt-quote', title: t(P + 'engineWords.record', detail.engineReason)},
            el('figcaption', {text: t(P + 'engineWords')}),
            el('blockquote', {text: t(P + 'engineWords.' + source, cause)}));
    }

    // ----- (1) the reasons with the facts they cite -----

    function reasonsCard(detail) {
        const reasons = detail.reasons || [];
        const anchored = new Set();
        const list = el('div', {class: 'zt-indicators'});
        reasons.forEach(reason => {
            const id = reason.fact && !anchored.has(reason.fact) ? 'zt-fact-' + reason.fact : null;
            if (reason.fact) {
                anchored.add(reason.fact);
            }
            const group = known('zt.console.reasonGroup.' + (reason.group || 'OTHER'), reason.group || '');
            const name = reason.factName ? ZT.factName(reason.factName) : group;
            list.append(el('div', {class: 'zt-indicator zt-fact-row', id, 'data-severity': 'INFO'},
                el('div', {class: 'zt-indicator-text'},
                    el('span', {class: 'zt-indicator-title', text: name, title: name}),
                    el('span', {class: 'zt-fact-value', text: reason.factText || reason.factValue || t(P + 'reasons.noValue'),
                        title: reason.factValue || null}),
                    el('span', {class: 'zt-indicator-rule', text: t(P + 'reasons.code', group, ZT.reasonName(reason.code)),
                        title: reason.code || ''})),
                el('span', {class: 'zt-fact-id', text: reason.fact || '—'})));
        });
        return ZT.card(t(P + 'reasons.title'), t(P + 'reasons.aside', ZT.count(reasons.length)),
            reasons.length ? list : muted(t(P + 'reasons.none')), modelWords(detail.modelReason), engineWords(detail));
    }

    // ----- (2) the explanations the model weighed -----

    function hypothesesCard(detail) {
        const hypotheses = detail.hypotheses || [];
        const cited = new Set((detail.reasons || []).map(reason => reason.fact).filter(Boolean));
        const body = hypotheses.length ? ZT.hypothesisBoard(hypotheses, {
            label: t(P + 'hypotheses.title'),
            name: hypothesisLabel,
            assessment: code => t(D + 'assessment.' + code),
            cited: (kind, fact) => t(D + 'cited.' + kind, fact),
            href: fact => cited.has(fact) ? '#zt-fact-' + fact : null
        }) : muted(t(P + 'hypotheses.none'));
        return ZT.card(t(P + 'hypotheses.title'), t(P + 'hypotheses.aside'), body);
    }

    /**
     * No reason codes: an older bundle that gives none, or a request that got no decision. (1) and (2) say
     * which and keep the model's sentence.
     */
    function unexplainedCard(detail) {
        const text = detail.action === 'NO_DECISION' ? t(P + 'unexplained.noDecision')
            : detail.source === 'MODEL_LESS' ? t(P + 'unexplained.modelLess')
                : t(P + 'unexplained.text', detail.bundle || '—');
        return ZT.card(ZT.title(P + 'unexplained.title'), null, el('div', {text}), modelWords(detail.modelReason),
            engineWords(detail));
    }

    // ----- (3) the comparison with the usual -----

    function judgement(deviation) {
        if (!deviation.compared) {
            return t(P + 'deviation.notCompared');
        }
        if (!deviation.different) {
            return t(P + 'deviation.same');
        }
        switch (deviation.explanation) {
            case 'EXPLAINED':
                return t(P + 'deviation.explained', deviation.explainedBy || '—');
            case 'UNEXPLAINED':
                return t(P + 'deviation.unexplained');
            case 'NOT_ESTABLISHED':
                return t(P + 'deviation.notEstablished');
            default:
                return t(P + 'deviation.differentUnknown');
        }
    }

    function comparisonCard(detail) {
        const deviations = detail.deviations || [];
        const baseline = detail.baselineStatus ? known(P + 'baseline.' + detail.baselineStatus, detail.baselineStatus)
            : t(P + 'baseline.unknown');
        const context = detail.contextLevel ? known(P + 'context.' + detail.contextLevel, detail.contextLevel) : null;
        // The requests and days the usual behaviour was learned from
        const learnedFrom = detail.baselineLearned != null && detail.baselineDays != null
            ? t(P + 'baseline.learnedFrom', ZT.count(detail.baselineLearned), ZT.count(detail.baselineDays)) : null;
        let body;
        if (deviations.length) {
            // A phone keeps the item, this time and the reading as columns, the usual as a line under this time,
            // and names the first column by its short head (the whole head in its title).
            const column = key => t(P + 'deviation.column.' + key);
            const head = el('tr', {},
                el('th', {scope: 'col', title: column('dimension')}, el('span', {class: 'zt-long', text: column('dimension')}),
                    el('span', {class: 'zt-short', text: t(P + 'deviation.column.item')})),
                el('th', {scope: 'col', class: 'zt-wide', text: column('usual')}),
                el('th', {scope: 'col', text: column('current')}),
                el('th', {scope: 'col', text: column('judgement')}));
            // The usual and the request's values in words, as the server reads the engine's notation.
            const rows = deviations.map(deviation => {
                const dimension = known(P + 'dimension.' + deviation.dimension, deviation.dimension || '—');
                const usual = deviation.usualText || '—';
                const current = deviation.currentText || deviation.current || '—';
                const reading = judgement(deviation);
                const usualLine = t(P + 'deviation.usualLine', usual);
                return el('tr', {}, el('td', {title: dimension, text: dimension}),
                    el('td', {class: 'zt-wide', title: usual, text: usual}),
                    el('td', {title: current + ' · ' + usualLine}, el('div', {text: current}),
                        el('div', {class: 'zt-short zt-muted', text: usualLine})),
                    el('td', {title: reading, text: reading}));
            });
            body = el('div', {class: 'modern-table zt-table-wrap'}, el('table', {class: 'zt-table'}, el('thead', {}, head),
                el('tbody', {}, rows)));
        } else {
            body = muted(t(P + 'deviation.none'));
        }
        // A decision stored before the usual values were kept says why its usual column is mostly empty.
        const note = deviations.length && !detail.usualKept ? muted(t(P + 'deviation.usualNotKept')) : null;
        return ZT.card(t(P + 'comparison.title'), [baseline, learnedFrom, context].filter(Boolean).join(' · '), body, note);
    }

    // ----- (4) what the model did not know -----

    function unknownCard(detail) {
        const entries = Object.entries(detail.unknown || {});
        const reasons = entries.map(([fact, why]) => ZT.unknownFact(fact, why));
        const body = entries.length ? ZT.valueRows(entries.map(([fact], index) => ({label: ZT.factName(fact),
            title: fact + ' · ' + reasons[index].next, value: reasons[index].reason})))
            : ZT.emptyNote(t(P + 'unknown.none'));
        const card = ZT.card(ZT.title(P + 'unknown.title'), entries.length ? t(P + 'unknown.aside', ZT.count(entries.length))
            : null, body);
        // The note is about the business records: a fact they do not supply is not answered by connecting them.
        return reasons.some(unknown => unknown.kind === 'NOT_INTEGRATED') ? ZT.withTip(card, t(P + 'unknown.note')) : card;
    }

    // ----- (5) what came of it -----

    function outcomeItem(text, at, note, href) {
        return el('li', {class: 'zt-result-row zt-outcome', title: note ? t(P + 'quote', note) : text},
            href ? el('a', {class: 'zt-result-name zt-link', href, text: text + ' ›'})
                : el('span', {class: 'zt-result-name', text}), el('span', {class: 'zt-muted', text: ZT.time(at)}));
    }

    /** The judgements of the same request that came after this one: what applied to the request from then on. */
    function laterDecisions(detail) {
        const at = new Date(detail.createdAt).getTime();
        return (detail.sameRequest || []).filter(other => new Date(other.createdAt).getTime() > at).map(other => ({
            at: other.createdAt, node: outcomeItem(t(P + 'outcomes.later', otherText(other)), other.createdAt, null,
                PAGES + '/decisions/' + encodeURIComponent(other.observationId))}));
    }

    function fillOutcomes(list, detail) {
        const outcomes = detail.outcomes || [];
        const came = outcomes.map(outcome => {
            const text = [known(D + 'outcome.' + outcome.kind, outcome.kind), outcome.actor,
                outcome.reason ? known(P + 'evaluation.reason.' + outcome.reason, outcome.reason) : null]
                .filter(Boolean).join(' · ');
            return {at: outcome.at, node: outcomeItem(text, outcome.at, outcome.note)};
        }).concat(laterDecisions(detail)).sort((a, b) => new Date(a.at) - new Date(b.at));
        list.replaceChildren(outcomeItem(t(P + 'outcomes.decided', actionLabel(detail.action)), detail.createdAt, null),
            ...came.map(item => item.node));
        if (!came.length) {
            list.append(el('li', {class: 'zt-muted zt-outcome-none', text: t(P + 'outcomes.none')}));
        }
        // A passed step-up or a release learned the request into the user's baseline
        if (detail.learned) {
            list.append(el('li', {class: 'zt-muted', text: t(P + 'outcomes.learned')}));
        }
        // What a breach taught was taken back
        if (detail.learningReversedAt) {
            list.append(outcomeItem(t(P + 'outcomes.learningReversed'), detail.learningReversedAt, null));
        }
    }

    function outcomesCard(detail, parts) {
        parts.outcomes = el('ul', {class: 'zt-result-rows zt-outcomes'});
        fillOutcomes(parts.outcomes, detail);
        return ZT.card(t(P + 'outcomes.title'), null, parts.outcomes);
    }

    // ----- (6) where the time went, and the records behind the decision -----

    /** Why a decision may have no seal: a stopped one is always due for it, an allowed one only by the sample. */
    function noEvidence(detail) {
        const why = detail.action === 'NO_DECISION' ? 'noDecision'
            : ['CHALLENGE', 'ESCALATE', 'BLOCK'].includes(detail.action) ? 'stopped' : 'allowed';
        return el('span', {class: 'zt-muted', text: t(P + 'links.noEvidence'), title: t(P + 'links.noEvidence.' + why)});
    }

    function timingsCard(detail) {
        const timings = detail.timings || {};
        const stages = STAGES.map(stage => ({label: t(O + 'stage.' + stage), ms: timings[stage]}));
        const wait = timings.USER_WAIT;
        let waited = null;
        if (wait != null) {
            waited = el('div', {text: t(P + 'timings.userWait', ZT.seconds(wait))});
        } else if (detail.timing === 'NEXT_REQUEST') {
            waited = muted(t(P + 'timings.async'));
        }
        // The model calls, the tokens and whether the answer was asked again
        const usage = ZT.valueRows([
            {label: t(P + 'usage.calls'), value: detail.modelCalls == null ? '—' : ZT.count(detail.modelCalls)},
            {label: t(P + 'usage.tokens'), value: detail.promptTokens == null && detail.outputTokens == null ? '—'
                : t(P + 'usage.tokensValue', ZT.count(detail.promptTokens || 0), ZT.count(detail.outputTokens || 0))},
            {label: t(P + 'usage.retried'), value: detail.retried == null ? '—'
                : t(P + (detail.retried ? 'usage.retriedYes' : 'usage.retriedNo'))}]);
        const card = ZT.card(t(P + 'timings.title'), t(P + 'chip.total', ZT.seconds(detail.totalMs)), waited,
            stages.some(stage => stage.ms != null) ? ZT.waterfall(stages) : ZT.empty('NOT_RECORDED'), usage);
        card.append(el('div', {class: 'zt-card-foot'},
            detail.auditId != null
                ? el('a', {class: 'zt-link', href: AUDIT + encodeURIComponent(detail.auditId), text: t(P + 'links.audit')})
                : el('span', {class: 'zt-muted', text: t(P + 'links.noAudit')}),
            detail.packageId
                ? el('a', {class: 'zt-link', href: EVIDENCE + encodeURIComponent(detail.packageId),
                    text: t(P + 'links.evidence')})
                : noEvidence(detail)));
        return card;
    }

    // ----- the administrator's evaluation -----

    /** What the standing block means before an evaluation, and after one that kept it or could not lift it. */
    function standingKey(detail) {
        const kinds = (detail.outcomes || []).map(outcome => outcome.kind).filter(kind => kind.startsWith('EVALUATED_'));
        const last = kinds[kinds.length - 1];
        return last === 'EVALUATED_VALID' ? 'evaluation.standingKept'
            : last === 'EVALUATED_INVALID' ? 'evaluation.standingLeft' : 'evaluation.standing';
    }

    function choices(legend, name, options) {
        return el('fieldset', {}, el('legend', {text: legend}), options.map(([value, text]) => el('label', {},
            el('input', {type: 'radio', name, value}), el('span', {text}))));
    }

    function evaluationCard(detail, parts) {
        const form = el('form', {class: 'zt-filters', novalidate: true});
        const verdict = choices(t(P + 'evaluation.question'), 'valid',
            [['true', t(P + 'evaluation.valid')], ['false', t(P + 'evaluation.invalid')]]);
        const reasons = choices(t(P + 'evaluation.reasonLegend'), 'reason',
            REASONS.map(reason => [reason, t(P + 'evaluation.reason.' + reason)]));
        reasons.disabled = true;
        const noteId = 'zt-evaluation-note';
        const note = el('textarea', {class: 'modern-input zt-textarea', id: noteId, name: 'note', rows: '3',
            maxlength: String(NOTE_LIMIT)});
        const save = el('button', {type: 'submit', class: 'modern-btn-primary'},
            el('i', {class: 'fas fa-check', 'aria-hidden': 'true'}), t(P + 'evaluation.save'));
        save.disabled = true;
        const status = el('div', {class: 'zt-item', role: 'status', 'aria-live': 'polite'});
        // The evaluation can make the decision a labelled case in the same step, from its seal.
        const promote = caseChoice(detail);
        // SHADOW does not decide on a user it would have blocked again while the block stands, as ENFORCE does not.
        parts.standing = detail.shadowBlockStands ? muted(t(P + standingKey(detail))) : null;
        form.append(...[verdict, reasons, el('label', {for: noteId, text: t(P + 'evaluation.note')}), note, parts.standing,
            promote ? promote.node : null, el('div', {class: 'zt-toolbar'}, save), status].filter(Boolean));
        if (promote) {
            promote.box.addEventListener('change', () => {
                save.lastChild.textContent = t(P + (promote.box.checked ? 'case.save' : 'evaluation.save'));
            });
        }

        const chosen = name => {
            const input = form.querySelector('input[name="' + name + '"]:checked');
            return input ? input.value : null;
        };
        const ready = () => {
            const valid = chosen('valid');
            reasons.disabled = valid !== 'false';
            save.disabled = valid == null || (valid === 'false' && chosen('reason') == null);
        };
        form.addEventListener('change', ready);
        form.addEventListener('input', () => {
            status.replaceChildren();
        });
        form.addEventListener('submit', async event => {
            event.preventDefault();
            const valid = chosen('valid');
            if (valid == null) {
                return;
            }
            const body = {valid: valid === 'true', reason: valid === 'false' ? chosen('reason') : null,
                note: note.value.trim() || null};
            if (promote && promote.box.checked) {
                await evaluateAsCase(detail, body, parts, status, save, ready);
                return;
            }
            save.disabled = true;
            status.replaceChildren(muted(t(P + 'evaluation.saving')));
            let result;
            try {
                result = await ZT.post(path + '/evaluation', body);
            } catch (error) {
                result = {ok: false, status: null, body: null};
            }
            if (result.ok) {
                await saved(result.body, parts, status);
            } else {
                status.replaceChildren(el('div', {class: 'zt-warning', role: 'alert', text: problem(result)}));
                ready();
            }
        });
        const card = ZT.card(t(P + 'evaluation.title'), detail.inReview ? t(P + 'evaluation.inReview') : null, form);
        parts.inReview = detail.inReview ? card.querySelector('.zt-card-head .zt-aside') : null;
        parts.observe = observeButton(detail, parts, status);
        const more = [parts.observe, breachButton(detail, parts, status)].filter(Boolean);
        if (more.length) {
            card.append(el('div', {class: 'zt-card-foot'}, more));
        }
        return card;
    }

    /** A block SHADOW remembers, ended without calling it not valid: its user is decided on again from the next request. */
    function observeButton(detail, parts, status) {
        if (!PARTS || !detail.shadowBlockStands) {
            return null;
        }
        const button = PARTS.button(t(P + 'observeAgain.button'), 'fa-eye', 'secondary',
            {'data-zt': 'observe-again', title: t(P + 'observeAgain.tip')});
        button.addEventListener('click', async () => {
            const asked = await PARTS.dialog({title: t(P + 'observeAgain.title'),
                rows: [[t(P + 'case.decision'), actionLabel(detail.action) + ' · ' + (ZT.shortResource(detail.resource) || '—')],
                    [t(P + 'observeAgain.user'), detail.user || '—']],
                content: [muted(t(P + 'observeAgain.explain'))],
                confirmLabel: t(P + 'observeAgain.confirm'), cancelLabel: t(P + 'case.cancel'), icon: 'fa-eye'});
            if (!asked) {
                return;
            }
            button.disabled = true;
            let result;
            try {
                result = await ZT.post(path + '/observe-again', {});
            } catch (error) {
                result = {ok: false, status: null, body: null};
            }
            if (result.ok) {
                status.replaceChildren();
                await reread(parts, status, true);
                return;
            }
            const ended = result.body && result.body.code === 'NO_STANDING_BLOCK';
            status.replaceChildren(el('div', {class: 'zt-warning', role: 'alert', text: ended ? t(P + 'observeAgain.ended')
                : t(P + 'observeAgain.failed', result.status == null ? '—' : result.status)}));
            button.disabled = ended;
        });
        return button;
    }

    /**
     * The decision read again after something was kept on it: its outcomes, its conclusion, and whether the block
     * SHADOW remembered still stands (failed: its store did not let it be lifted, so its answer is not relied on).
     */
    async function reread(parts, status, stood, failed) {
        let fresh;
        try {
            fresh = await ZT.load(path);
        } catch (error) {
            status.append(muted(t(P + 'evaluation.reloadFailed')));
            return;
        }
        fillOutcomes(parts.outcomes, fresh);
        parts.conclusion.textContent = fresh.conclusion || '—';
        if (stood && !failed) {
            status.append(el('div', {text: t(P + (fresh.shadowBlockStands ? 'evaluation.blockStands'
                : 'evaluation.observedAgain'))}));
        }
        if (parts.standing && fresh.shadowBlockStands) {
            parts.standing.textContent = t(P + standingKey(fresh));
        }
        if (stood && !failed && !fresh.shadowBlockStands) {
            [parts.standing, parts.observe].filter(Boolean).forEach(node => node.remove());
            parts.standing = null;
        }
    }

    // ----- the decision made a labelled case, and an allowed request found a breach -----

    /**
     * The choice to make the decision a case with its evaluation: only from its seal (a decision not sealed says so),
     * and a decision the second analysis decided is said to be counted apart.
     */
    function caseChoice(detail) {
        if (!PARTS || !ANSWER) {
            return null;
        }
        const box = el('input', {type: 'checkbox', name: 'asCase', disabled: detail.packageId ? null : true,
            'data-zt': 'as-case'});
        const lines = [detail.packageId ? null : t(P + 'case.notSealed'),
            detail.stage === 'LAYER2' ? t(P + 'case.secondAnalysis') : null].filter(Boolean);
        return {box, node: el('div', {class: 'zt-item'}, el('label', {class: 'pv-toggle'}, box,
            el('span', {text: t(P + 'case.choice')})), ...lines.map(line => muted(line)))};
    }

    /** The answer of the case in the confirmation, then the evaluation and the case kept together, or neither. */
    async function evaluateAsCase(detail, evaluation, parts, status, save, ready) {
        const answer = ANSWER.fields({action: detail.action, evaluation});
        const asked = await PARTS.dialog({title: t(P + 'case.title'),
            rows: [[t(P + 'case.decision'), actionLabel(detail.action) + ' · ' + (ZT.shortResource(detail.resource) || '—')],
                [t(P + 'case.evaluation'), evaluation.valid ? t(P + 'evaluation.valid')
                    : t(P + 'evaluation.invalid') + ' · ' + known(P + 'evaluation.reason.' + evaluation.reason,
                    evaluation.reason || '—')]],
            content: [ANSWER.privacyNotice(), answer.node, muted(t(P + 'case.note'))],
            confirmLabel: t(P + 'case.save'),
            cancelLabel: t(P + 'case.cancel'), icon: 'fa-upload', check: answer.check});
        if (!asked) {
            return;
        }
        save.disabled = true;
        status.replaceChildren(muted(t(P + 'evaluation.saving')));
        let result;
        try {
            result = await ZT.post(path + '/case', {evaluation, answer: answer.read()});
        } catch (error) {
            result = {ok: false, status: null, body: null};
        }
        if (result.ok) {
            await saved({kind: result.body.evaluation, liftFailed: result.body.liftFailed}, parts, status);
            status.prepend(el('div', {text: t(P + 'case.saved', ANSWER.doneLines(result.body).join(' · '))}));
        } else {
            const why = ANSWER.refusal(result.body);
            status.replaceChildren(el('div', {class: 'zt-warning', role: 'alert', text: t(P + 'case.failed',
                why || (result.status == null ? '—' : result.status))}));
            ready();
        }
    }

    /**
     * An allowed request later found a breach: kept as the outcome of its decision, once, and what the requests of its
     * session taught is taken back. While something they taught still stands, the button takes back the rest.
     */
    function breachButton(detail, parts, status) {
        if (!PARTS || detail.action !== 'ALLOW') {
            return null;
        }
        const already = (detail.outcomes || []).some(outcome => outcome.kind === 'ALLOWED_BREACH_CONFIRMED');
        let left = already && detail.breachStillLearned;
        const button = PARTS.button(t(P + (left ? 'laterBreach.takeBack' : already ? 'laterBreach.already'
            : 'laterBreach.button')), 'fa-exclamation-triangle', 'secondary', {'data-zt': 'breach',
            disabled: already && !left ? true : null, title: t(P + (left ? 'laterBreach.takeBackTip' : 'laterBreach.tip'))});
        button.dataset.left = String(Boolean(left));
        button.addEventListener('click', async () => {
            if (left) {
                left = await keepBreach(button, null, parts, status);
                return;
            }
            const note = el('textarea', {class: 'modern-input zt-textarea', name: 'breachNote', rows: '3',
                maxlength: String(NOTE_LIMIT), placeholder: t(P + 'laterBreach.noteHint'), 'aria-label': t(P + 'laterBreach.note')});
            const asked = await PARTS.dialog({title: t(P + 'laterBreach.title'),
                rows: [[t(P + 'case.decision'), actionLabel(detail.action) + ' · ' + (ZT.shortResource(detail.resource) || '—')],
                    [t(P + 'laterBreach.request'), detail.requestId || '—']],
                content: [PARTS.field(t(P + 'laterBreach.note'), note), muted(t(P + 'laterBreach.explain'))],
                confirmLabel: t(P + 'laterBreach.confirm'), cancelLabel: t(P + 'case.cancel'),
                icon: 'fa-exclamation-triangle'});
            if (asked) {
                left = await keepBreach(button, note.value.trim() || null, parts, status);
            }
        });
        return button;
    }

    /**
     * Records the breach and says what stopped being the user's usual behaviour.
     *
     * @returns whether something the breach taught still stands, to be taken back by the button
     */
    async function keepBreach(button, note, parts, status) {
        button.disabled = true;
        let result;
        try {
            result = await ZT.post(path + '/breach', {note});
        } catch (error) {
            result = {ok: false, status: null, body: null};
        }
        if (!result.ok) {
            const why = result.body && result.body.detail ? result.body.detail : '';
            status.replaceChildren(el('div', {class: 'zt-warning', role: 'alert', text: result.status === 400
                ? t(P + 'laterBreach.refused', why) : t(P + 'laterBreach.failed', result.status == null ? '—' : result.status)}));
            button.disabled = false;
            return button.dataset.left === 'true';
        }
        const kept = result.body;
        status.replaceChildren(...[
            kept.already && kept.reversed ? null
                : el('div', {text: t(P + (kept.already ? 'laterBreach.kept' : 'laterBreach.saved'))}),
            kept.reversed ? el('div', {text: t(P + 'laterBreach.reversed', ZT.count(kept.reversed))}) : null,
            kept.learningReversed ? null : el('div', {class: 'zt-warning', role: 'alert',
                text: t(P + 'laterBreach.reverseFailed')})].filter(Boolean));
        button.lastChild.textContent = t(P + (kept.learningReversed ? 'laterBreach.already' : 'laterBreach.takeBack'));
        button.disabled = kept.learningReversed;
        button.dataset.left = String(!kept.learningReversed);
        await reread(parts, status, false);
        return !kept.learningReversed;
    }

    function problem(result) {
        if (result.status === 400) {
            const detail = result.body && result.body.detail ? result.body.detail : '';
            return t(P + 'evaluation.invalidRequest', detail);
        }
        if (result.status === 404) {
            return t(P + 'evaluation.notFound');
        }
        return t(P + 'evaluation.failed', result.status == null ? '—' : result.status);
    }

    /** Saved: say so, read the outcomes again (the conclusion follows the last outcome) and offer the next review. */
    async function saved(body, parts, status) {
        const kind = body && body.kind ? body.kind : null;
        status.replaceChildren(el('div', {text: t(P + 'evaluation.saved',
            kind ? known('zt.console.outcome.' + kind, kind) : '')}));
        // The evaluation took the decision out of the review queue
        [parts.inReview, content.querySelector('[data-zt="in-review"]')].filter(Boolean).forEach(node => node.remove());
        const failed = Boolean(body && body.liftFailed && parts.standing);
        if (failed) {
            status.append(el('div', {class: 'zt-warning', role: 'alert', text: t(P + 'evaluation.liftFailed')}));
        }
        await reread(parts, status, Boolean(parts.standing), failed);
        try {
            const queue = await ZT.load('/review-queue', {cursor: null});
            const next = queue.items.find(item => item.observationId !== observationId);
            status.append(next
                ? el('a', {class: 'zt-link', href: PAGES + '/decisions/' + encodeURIComponent(next.observationId),
                    text: t(P + 'evaluation.next', ZT.count(queue.pending))})
                : muted(t(P + 'evaluation.queueEmpty')));
        } catch (error) {
            // The next review is a convenience; the evaluation is kept either way.
        }
    }

    // ----- the screen -----

    function render(detail) {
        drawBand(detail);
        const parts = {};
        content.replaceChildren(
            grid(span(conclusionCard(detail, parts), 12)),
            detail.explained ? grid(span(reasonsCard(detail), 6), span(hypothesesCard(detail), 6))
                : grid(span(unexplainedCard(detail), 12)),
            grid(span(comparisonCard(detail), 8), span(unknownCard(detail), 4)),
            grid(span(outcomesCard(detail, parts), 4), span(timingsCard(detail), 4), span(evaluationCard(detail, parts), 4)));
        const hash = window.location.hash ? decodeURIComponent(window.location.hash.slice(1)) : '';
        const anchor = hash ? document.getElementById(hash) : null;
        if (anchor) {
            anchor.scrollIntoView();
        }
    }

    function notFound() {
        band.replaceChildren(el('a', {class: 'zt-link', href: PAGES + '/decisions', text: t(P + 'band.back')}));
        content.replaceChildren(grid(span(ZT.card(t(P + 'notFound.title'), null,
            el('div', {text: t(P + 'notFound.text', observationId || '—')})), 12)));
    }

    async function draw() {
        if (!root || !content) {
            return;
        }
        try {
            render(await ZT.load(path));
        } catch (error) {
            if (error && error.message === '404') {
                notFound();
            } else {
                ZT.failed(content, error);
            }
        }
    }

    draw();
})(window.ZT);
