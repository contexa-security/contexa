/*
 * The confirmation of a change of the AI decision mode (contexa/fragments/mode-confirm), opened by the system settings
 * and by the adoption screen. The change takes effect for every protected request at once, so it is asked first: what the
 * new mode does, what the SHADOW trial found before ENFORCE, how to go back, and why the mode changes.
 */
(function (global) {
    'use strict';

    const ADOPTION = '/contexa/admin/api/zero-trust/adoption';
    const FIGURES = ['verdict', 'unmet', 'insufficient', 'users', 'blocked'];

    function part(id) {
        return document.getElementById('mode-confirm-' + id);
    }

    function word(attribute, key) {
        const found = part('words').querySelector('[data-' + attribute + '="' + key + '"]');
        return found ? found.textContent : key;
    }

    function figures(read) {
        FIGURES.forEach(id => {
            part(id).textContent = read(id);
        });
    }

    /** The criteria that hold the change back: what is not met and what cannot be judged yet are two lists. */
    function showTrial(adoption) {
        const named = status => (adoption.criteria || []).filter(criterion => criterion.status === status)
            .map(criterion => word('criterion', criterion.key)).join(' · ') || word('word', 'none');
        const would = adoption.wouldHave || {};
        const shown = {verdict: word('verdict', adoption.verdict), unmet: named('UNMET'),
            insufficient: named('INSUFFICIENT'), users: Number(would.users || 0).toLocaleString(),
            blocked: Number(would.blockedAccounts || 0).toLocaleString()};
        figures(id => shown[id]);
    }

    async function readTrial() {
        figures(() => '…');
        try {
            const response = await fetch(ADOPTION, {headers: {Accept: 'application/json'}, credentials: 'same-origin'});
            if (!response.ok) {
                throw new Error('HTTP ' + response.status);
            }
            showTrial(await response.json());
        } catch (unread) {
            figures(() => word('word', 'unread'));
        }
    }

    /**
     * Asks for the change.
     *
     * @param change {from, to, reason (what was written already), adoption (the trial the screen shows; it is read when
     *               missing), save(reason) (makes the change; a rejection with a message keeps the window open and says
     *               it, and false keeps it open because the page is leaving), focus (what gets the keyboard back)}
     */
    function open(change) {
        const dialog = document.getElementById('mode-confirm');
        const form = part('form');
        const reason = part('reason');
        const submit = part('submit');
        const problem = part('problem');
        part('from').textContent = word('mode', change.from);
        part('to').textContent = word('mode', change.to);
        dialog.querySelectorAll('[data-for]').forEach(each => {
            each.hidden = each.getAttribute('data-for') !== change.to;
        });
        // The screen of the trial does not link to itself.
        part('adoption').hidden = part('adoption').hidden || Boolean(change.adoption);
        reason.value = change.reason || '';
        problem.hidden = true;
        submit.disabled = false;

        const close = () => {
            dialog.hidden = true;
            document.removeEventListener('keydown', keys);
            if (change.focus) {
                change.focus.focus();
            }
        };
        // The keys are read from the whole page: a click on the words of the window takes the keyboard off its fields.
        const keys = event => {
            if (event.key === 'Escape') {
                close();
            } else if (event.key === 'Tab') {
                const stops = Array.from(dialog.querySelectorAll('a, button, textarea'))
                    .filter(each => each.offsetParent !== null && !each.disabled);
                const first = stops[0];
                const last = stops[stops.length - 1];
                const inside = dialog.contains(document.activeElement) && document.activeElement !== dialog;
                if (event.shiftKey && (!inside || document.activeElement === first)) {
                    event.preventDefault();
                    last.focus();
                } else if (!event.shiftKey && (!inside || document.activeElement === last)) {
                    event.preventDefault();
                    first.focus();
                }
            }
        };
        form.onsubmit = async event => {
            event.preventDefault();
            const given = reason.value.trim();
            if (!given) {
                reason.value = '';
                reason.reportValidity();
                return;
            }
            submit.disabled = true;
            problem.hidden = true;
            try {
                if (await change.save(given) !== false) {
                    close();
                }
            } catch (failed) {
                problem.textContent = failed && failed.message ? failed.message : word('word', 'failed');
                problem.hidden = false;
                submit.disabled = false;
            }
        };
        part('cancel').onclick = close;
        document.addEventListener('keydown', keys);
        dialog.hidden = false;
        if (change.to === 'ENFORCE') {
            if (change.adoption) {
                showTrial(change.adoption);
            } else {
                readTrial();
            }
        }
        reason.focus();
    }

    global.ContexaModeConfirm = {open, failed: () => word('word', 'failed')};
})(window);
