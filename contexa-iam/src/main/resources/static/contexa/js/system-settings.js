(function () {
    'use strict';

    var ADOPTION = '/contexa/admin/api/zero-trust/adoption';

    function byId(id) {
        return document.getElementById(id);
    }

    function fadeSavedBanner() {
        var banner = document.querySelector('.system-settings-banner-success');
        if (banner) {
            window.setTimeout(function () {
                banner.classList.add('is-fading');
            }, 3000);
        }
    }

    /**
     * A change of the AI decision mode takes effect for every protected request at once, so saving it asks first: what the
     * new mode does, what the SHADOW trial found before ENFORCE, how to go back, and why the mode changes. A save that
     * keeps the mode is sent as it is.
     */
    function confirmModeChange() {
        var dialog = byId('mode-confirm');
        var form = document.querySelector('.system-settings-form');
        var select = byId('securityZeroTrustMode');
        if (!dialog || !form || !select) {
            return;
        }
        var box = byId('mode-confirm-form');
        var reason = byId('mode-confirm-reason');
        var formReason = byId('modeChangeReason');
        var inEffect = dialog.getAttribute('data-mode');
        var confirmed = false;

        function word(attribute, key) {
            var found = byId('mode-confirm-words').querySelector('[data-' + attribute + '="' + key + '"]');
            return found ? found.textContent : key;
        }

        function optionText(mode) {
            var option = Array.prototype.find.call(select.options, function (each) {
                return each.value === mode;
            });
            return option ? option.textContent : mode;
        }

        function fact(id, text) {
            byId('mode-confirm-' + id).textContent = text;
        }

        function showTrial() {
            ['verdict', 'unmet', 'users', 'blocked'].forEach(function (id) {
                fact(id, '…');
            });
            window.fetch(ADOPTION, {headers: {Accept: 'application/json'}, credentials: 'same-origin'})
                .then(function (response) {
                    if (!response.ok) {
                        throw new Error('HTTP ' + response.status);
                    }
                    return response.json();
                })
                .then(function (adoption) {
                    var open = (adoption.criteria || []).filter(function (criterion) {
                        return criterion.status === 'UNMET' || criterion.status === 'INSUFFICIENT';
                    }).map(function (criterion) {
                        return word('criterion', criterion.key);
                    });
                    var would = adoption.wouldHave || {};
                    fact('verdict', word('verdict', adoption.verdict));
                    fact('unmet', open.length ? open.join(' · ') : word('word', 'none'));
                    fact('users', Number(would.users || 0).toLocaleString());
                    fact('blocked', Number(would.blockedAccounts || 0).toLocaleString());
                })
                .catch(function () {
                    ['verdict', 'unmet', 'users', 'blocked'].forEach(function (id) {
                        fact(id, word('word', 'unread'));
                    });
                });
        }

        function open(mode) {
            byId('mode-confirm-from').textContent = optionText(inEffect);
            byId('mode-confirm-to').textContent = optionText(mode);
            dialog.querySelectorAll('[data-for]').forEach(function (part) {
                part.hidden = part.getAttribute('data-for') !== mode;
            });
            reason.value = formReason ? formReason.value : '';
            dialog.hidden = false;
            if (mode === 'ENFORCE') {
                showTrial();
            }
            reason.focus();
        }

        function close() {
            dialog.hidden = true;
            form.querySelector('.system-settings-save').focus();
        }

        form.addEventListener('submit', function (event) {
            if (confirmed || select.value === inEffect) {
                return;
            }
            event.preventDefault();
            open(select.value);
        });
        box.addEventListener('submit', function (event) {
            event.preventDefault();
            var given = reason.value.trim();
            if (!given) {
                reason.value = '';
                reason.reportValidity();
                return;
            }
            if (formReason) {
                formReason.value = given;
            }
            confirmed = true;
            form.submit();
        });
        byId('mode-confirm-cancel').addEventListener('click', close);
        dialog.addEventListener('keydown', function (event) {
            if (event.key === 'Escape') {
                close();
                return;
            }
            if (event.key !== 'Tab') {
                return;
            }
            // The keyboard stays inside the dialog while it is open.
            var stops = Array.prototype.filter.call(dialog.querySelectorAll('a, button, textarea'), function (each) {
                return each.offsetParent !== null;
            });
            var first = stops[0];
            var last = stops[stops.length - 1];
            if (event.shiftKey && document.activeElement === first) {
                event.preventDefault();
                last.focus();
            } else if (!event.shiftKey && document.activeElement === last) {
                event.preventDefault();
                first.focus();
            }
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        fadeSavedBanner();
        confirmModeChange();
    });
})();
