(function () {
    'use strict';

    function fadeSavedBanner() {
        const banner = document.querySelector('.system-settings-banner-success');
        if (banner) {
            window.setTimeout(() => {
                banner.classList.add('is-fading');
            }, 3000);
        }
    }

    /** Saving a change of the AI decision mode asks first (mode-confirm.js); a save that keeps the mode is sent as it is. */
    function confirmModeChange() {
        const form = document.querySelector('.system-settings-form');
        const select = document.getElementById('securityZeroTrustMode');
        const reason = document.getElementById('modeChangeReason');
        if (!form || !select || !document.getElementById('mode-confirm')) {
            return;
        }
        const stored = form.dataset.mode;
        form.addEventListener('submit', event => {
            if (select.value === stored) {
                return;
            }
            event.preventDefault();
            window.ContexaModeConfirm.open({from: stored, to: select.value, reason: reason ? reason.value : '',
                focus: form.querySelector('.system-settings-save'),
                save: given => {
                    if (reason) {
                        reason.value = given;
                    }
                    form.submit();
                    return false;
                }});
        });
    }

    document.addEventListener('DOMContentLoaded', () => {
        fadeSavedBanner();
        confirmModeChange();
    });
})();
