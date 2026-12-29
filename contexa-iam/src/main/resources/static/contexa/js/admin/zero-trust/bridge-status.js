/*
 * The user bridge status screen (/contexa/admin/zero-trust/bridge). The server writes every count, share and word; this
 * script gives each bar the width of its share (data-share, between 0 and 1), so the page holds no inline style, and
 * hands the period the other screens were read in on to their tabs, as they do (console-common.js).
 */
(function () {
    'use strict';

    function widthOf(element) {
        var share = parseFloat(element.getAttribute('data-share'));
        if (!isFinite(share) || share < 0) {
            share = 0;
        }
        return (Math.min(1, share) * 100) + '%';
    }

    function keepPeriodOnTabs() {
        var kept = new URLSearchParams(window.location.search);
        document.querySelectorAll('a[data-zt-tab]').forEach(function (link) {
            var target = new URL(link.getAttribute('href'), window.location.origin);
            ['period', 'from', 'to', 'tenant'].forEach(function (name) {
                if (kept.get(name)) {
                    target.searchParams.set(name, kept.get(name));
                }
            });
            link.setAttribute('href', target.pathname + target.search);
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        var page = document.querySelector('.bs-page');
        if (!page) {
            return;
        }
        keepPeriodOnTabs();
        page.querySelectorAll('.bs-bar-fill[data-share], .bs-stacked-part[data-share]').forEach(function (element) {
            element.style.width = widthOf(element);
        });
    });
})();
