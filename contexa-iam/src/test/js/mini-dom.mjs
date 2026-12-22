// The part of a browser's document that a console script needs to be run by node: a page built from markup, elements
// found by simple selectors, and what a script reads and writes on them. It draws nothing and loads nothing.

const VOID = new Set(['input', 'meta', 'br', 'img', 'link', 'hr']);

function decode(text) {
    return text.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#0?39;/g, "'")
        .replace(/&times;/g, '×').replace(/&amp;/g, '&');
}

function camel(name) {
    return name.replace(/-([a-z])/g, (match, letter) => letter.toUpperCase());
}

/** A selector of tags, ids, classes, attributes and :checked or :disabled, with descendants and lists of selectors. */
function matcherOf(selector) {
    const steps = selector.trim().split(/\s+(?![^[]*])/).map(step => {
        const tests = [];
        const tag = /^[a-z][a-z0-9]*/i.exec(step);
        let rest = step;
        if (tag) {
            tests.push(el => el.tagName === tag[0].toLowerCase());
            rest = step.slice(tag[0].length);
        }
        const part = /([#.])([\w-]+)|\[([\w-]+)(?:="([^"]*)")?]|:(checked|disabled)/g;
        let read = 0;
        for (let found = part.exec(rest); found; found = part.exec(rest)) {
            read += found[0].length;
            const [, kind, name, attribute, value, state] = found;
            if (kind === '#') tests.push(el => el.getAttribute('id') === name);
            else if (kind === '.') tests.push(el => el.classList.contains(name));
            else if (state) tests.push(el => el[state]);
            else tests.push(el => el.getAttribute(attribute) !== null
                && (value === undefined || el.getAttribute(attribute) === value));
        }
        if (read !== rest.length) throw new Error('a selector this page does not know: ' + selector);
        return el => tests.every(test => test(el));
    });
    return el => {
        if (!steps[steps.length - 1](el)) return false;
        let at = el.parentElement;
        for (let i = steps.length - 2; i >= 0; i--) {
            while (at && !steps[i](at)) at = at.parentElement;
            if (!at) return false;
            at = at.parentElement;
        }
        return true;
    };
}

const matches = (el, selector) => selector.split(',').some(one => matcherOf(one)(el));

class Element {
    constructor(tagName) {
        this.tagName = tagName;
        this.attributes = new Map();
        this.childNodes = [];
        this.parentElement = null;
        this.listeners = {};
        this.style = {};
        this.checked = false;
        this.disabled = false;
        this.value = '';
        const el = this;
        this.classList = {
            list: () => (el.getAttribute('class') || '').split(/\s+/).filter(Boolean),
            contains: name => el.classList.list().includes(name),
            add: name => el.setAttribute('class', [...new Set([...el.classList.list(), name])].join(' ')),
            remove: name => el.setAttribute('class', el.classList.list().filter(one => one !== name).join(' ')),
            toggle: (name, on = !el.classList.contains(name)) => (on ? el.classList.add(name) : el.classList.remove(name)),
        };
        this.dataset = new Proxy({}, {
            get: (target, key) => el.getAttribute('data-' + String(key).replace(/[A-Z]/g, c => '-' + c.toLowerCase())) ?? undefined,
            set: (target, key, value) => {
                el.setAttribute('data-' + key.replace(/[A-Z]/g, c => '-' + c.toLowerCase()), value);
                return true;
            },
        });
    }

    getAttribute(name) {
        return this.attributes.has(name) ? this.attributes.get(name) : null;
    }

    setAttribute(name, value) {
        this.attributes.set(name, String(value));
    }

    removeAttribute(name) {
        this.attributes.delete(name);
    }

    get children() {
        return this.childNodes.filter(node => node instanceof Element);
    }

    get textContent() {
        return this.childNodes.map(node => (node instanceof Element ? node.textContent : node)).join('');
    }

    set textContent(text) {
        this.childNodes = [String(text)];
    }

    set innerHTML(markup) {
        this.childNodes = [];
        parse(String(markup), this);
    }

    insertAdjacentHTML(position, markup) {
        if (position !== 'beforeend') throw new Error('a position this page does not know: ' + position);
        parse(String(markup), this);
    }

    remove() {
        this.parentElement.childNodes = this.parentElement.childNodes.filter(node => node !== this);
    }

    all() {
        return this.children.flatMap(child => [child, ...child.all()]);
    }

    querySelectorAll(selector) {
        return this.all().filter(el => matches(el, selector));
    }

    querySelector(selector) {
        return this.querySelectorAll(selector)[0] || null;
    }

    closest(selector) {
        for (let at = this; at; at = at.parentElement) {
            if (matches(at, selector)) return at;
        }
        return null;
    }

    addEventListener(type, listener) {
        (this.listeners[type] ||= []).push(listener);
    }

    focus() {
    }
}

function parse(markup, root) {
    const token = /<!--[\s\S]*?-->|<\/([a-z0-9]+)>|<([a-z0-9]+)((?:\s+[\w:-]+(?:="[^"]*")?)*)\s*\/?>|([^<]+)/gi;
    let at = root;
    let read = 0;
    for (let found = token.exec(markup); found; found = token.exec(markup)) {
        if (found.index !== read) throw new Error('markup that is not well formed: ' + markup.slice(read, read + 80));
        read = token.lastIndex;
        const [, closed, opened, attributes, text] = found;
        if (closed) {
            if (at.tagName !== closed.toLowerCase()) throw new Error(`</${closed}> closes <${at.tagName}>`);
            at = at.parentElement;
        } else if (opened) {
            const el = new Element(opened.toLowerCase());
            for (const [, name, value] of (attributes || '').matchAll(/([\w:-]+)(?:="([^"]*)")?/g)) {
                el.setAttribute(name, decode(value ?? ''));
                if (name === 'checked' || name === 'disabled') el[name] = true;
                if (name === 'value') el.value = decode(value ?? '');
                if (name === 'style') {
                    (value || '').split(';').map(rule => rule.split(':')).filter(rule => rule.length === 2)
                        .forEach(([key, set]) => { el.style[camel(key.trim())] = set.trim(); });
                }
            }
            el.parentElement = at;
            at.childNodes.push(el);
            if (!VOID.has(el.tagName)) at = el;
        } else if (text) {
            at.childNodes.push(decode(text));
        }
    }
    if (read !== markup.length || at !== root) throw new Error('markup that is not well formed: ' + markup.slice(read, read + 80));
}

/** A document of the markup. */
export function documentOf(markup) {
    const root = new Element('html');
    root.innerHTML = markup;
    return {
        getElementById: id => root.querySelector('#' + id),
        querySelector: selector => root.querySelector(selector),
        querySelectorAll: selector => root.querySelectorAll(selector),
        addEventListener: () => {
        },
    };
}
