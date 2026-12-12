'use strict';
/**
 * Behaviour test for the translated live results of assets/admin.js.
 *
 * It loads the real script into a minimal fake DOM, feeds it a "translation" of every string localized by
 * Admin::enqueue_assets() and checks that the dynamically rebuilt rows, controls, statuses, empty states and
 * retry messages use it. Run with: node tests/js/localization.test.js
 */
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const root = path.resolve(__dirname, '..', '..');
const script = fs.readFileSync(path.join(root, 'assets', 'admin.js'), 'utf8');
const php = fs.readFileSync(path.join(root, 'includes', 'class-admin.php'), 'utf8');

// ---- The localized strings, taken from the PHP source and "translated" with a visible marker. ----
const block = php.slice(php.indexOf("'strings' => array("), php.indexOf('\t\t\t)\n\t\t);\n\t}', php.indexOf("'strings' => array(")));
const statusEnglish = { ok: 'OK', broken: 'Broken', error: 'Error', blocked: 'Blocked', redirect_error: 'Redirect error', completed: 'Completed', interrupted: 'Interrupted' };
const MARK = '[xx] ';
const strings = {};
for (const match of block.matchAll(/'(\w+)'\s*=>\s*(?:self::status_label\( '(\w+)' \)|__\( '((?:[^'\\]|\\.)*)', 'urlsniff' \))/g)) {
	const english = match[2] ? statusEnglish[match[2]] : match[3].replace(/\\'/g, "'");
	strings[match[1]] = MARK + english;
}
assert.ok(Object.keys(strings).length > 70, 'the localized strings were found in the PHP source');

// ---- Every string key the script uses exists in the localized set. ----
const used = new Set();
for (const match of script.matchAll(/(?:text|format)\('(\w+)'/g)) used.add(match[1]);
for (const match of script.matchAll(/config\.strings\.(\w+)/g)) used.add(match[1]);
for (const key of used) assert.ok(key in strings, `string "${key}" used by admin.js is not localized`);

// ---- Minimal fake DOM. ----
class El {
	constructor(tag) { this.tagName = tag.toUpperCase(); this.children = []; this.attrs = {}; this.dataset = {}; this.parent = null; this.className = ''; this.hidden = false; this._text = ''; this.listeners = {}; this.value = ''; this.disabled = false; }
	get textContent() { return this.children.length ? this.children.map((c) => c.textContent).join('') : this._text; }
	set textContent(v) { this.children = []; this._text = String(v); }
	get classList() {
		const el = this;
		const list = () => el.className.split(/\s+/).filter(Boolean);
		return { contains: (c) => list().includes(c), add: (c) => { if (!list().includes(c)) el.className = [...list(), c].join(' '); }, remove: (c) => { el.className = list().filter((x) => x !== c).join(' '); }, toggle: (c, on) => { if (on) this.add(c); else this.remove(c); } };
	}
	get cells() { return this.children.filter((c) => ['TD', 'TH'].includes(c.tagName)); }
	set colSpan(v) { this.attrs.colspan = v; }
	get colSpan() { return this.attrs.colspan || 1; }
	set tabIndex(v) { this.attrs.tabindex = v; }
	set type(v) { this.attrs.type = v; }
	get type() { return this.attrs.type; }
	set placeholder(v) { this.attrs.placeholder = v; }
	get placeholder() { return this.attrs.placeholder; }
	set href(v) { this.attrs.href = v; }
	get href() { return this.attrs.href; }
	set target(v) { this.attrs.target = v; }
	set rel(v) { this.attrs.rel = v; }
	append(...nodes) { nodes.forEach((n) => { if (typeof n === 'string') { const t = new El('#text'); t._text = n; n = t; } n.parent = this; this.children.push(n); }); }
	prepend(...nodes) { this.append(...nodes); }
	replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
	remove() { if (this.parent) this.parent.children = this.parent.children.filter((c) => c !== this); }
	setAttribute(k, v) { this.attrs[k] = String(v); }
	getAttribute(k) { return this.attrs[k] ?? null; }
	removeAttribute(k) { delete this.attrs[k]; }
	addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
	closest(sel) { for (let n = this; n; n = n.parent) if (n.matches(sel)) return n; return null; }
	matches(sel) { return sel.split(',').some((part) => matchChain(this, part.trim())); }
	descendants() { return this.children.flatMap((c) => [c, ...c.descendants()]); }
	querySelectorAll(sel) { return this.descendants().filter((n) => n.matches(sel)); }
	querySelector(sel) { return this.querySelectorAll(sel)[0] || null; }
	focus() {}
	getBoundingClientRect() { return { width: 0, height: 0 }; }
	get style() { return (this._style = this._style || {}); }
}
const compound = (el, token) => {
	for (const m of token.matchAll(/(#[\w-]+)|(\.[\w-]+)|(\[[^\]]+\])|^([a-z][a-z0-9]*)/gi)) {
		if (m[1] && el.attrs.id !== m[1].slice(1)) return false;
		if (m[2] && !el.classList.contains(m[2].slice(1))) return false;
		if (m[4] && el.tagName !== m[4].toUpperCase()) return false;
		if (m[3]) {
			const [, name, value] = /\[([\w-]+)(?:=["']?([^"'\]]*)["']?)?\]/.exec(m[3]);
			const dataName = name.startsWith('data-') ? name.slice(5).replace(/-(\w)/g, (_, c) => c.toUpperCase()) : null;
			const actual = dataName && dataName in el.dataset ? el.dataset[dataName] : el.attrs[name];
			if (actual === undefined || (value !== undefined && actual !== value)) return false;
		}
	}
	return true;
};
function matchChain(el, selector) {
	const tokens = selector.split(/\s+/);
	if (!compound(el, tokens[tokens.length - 1])) return false;
	let node = el.parent;
	for (let i = tokens.length - 2; i >= 0; i--) {
		while (node && !compound(node, tokens[i])) node = node.parent;
		if (!node) return false;
		node = node.parent;
	}
	return true;
}

const doc = new El('html');
doc.createElement = (tag) => new El(tag);
doc.addEventListener = () => {};
const build = (tag, className, parent, extra = {}) => { const el = new El(tag); el.className = className; Object.assign(el, extra); (parent || doc).append(el); return el; };
const wrap = build('div', 'urlsniff-wrap');
build('section', 'urlsniff-progress', wrap);
build('span', 'urlsniff-progress-label', doc.querySelector('.urlsniff-progress'));
build('progress', '', doc.querySelector('.urlsniff-progress'));
const results = build('section', 'urlsniff-results', wrap);
const toolbar = build('div', 'urlsniff-toolbar', results);
build('span', 'urlsniff-result-count', toolbar);
build('p', 'urlsniff-footnote', results);
const tableWrap = build('div', 'urlsniff-table-wrap', results);
const table = build('table', 'widefat urlsniff-table', tableWrap);
const headRow = build('tr', '', build('thead', '', table));
['', 'URL', 'Content', 'Type', 'Result', 'Replacement URL'].forEach((label) => { const th = build('th', '', headRow); th.textContent = label; });
build('tbody', '', table);

// ---- Server responses: a first refresh with results, a failed one, and an empty one. ----
const rows = [
	{ id: 1, url: 'https://a.example/x', final_url: 'https://b.example/y', link_type: 'link', status: 'broken', status_code: 404, error: '', post_title: 'Hello', edit_link: 'https://site.example/wp-admin/post.php?post=1&action=edit' },
	{ id: 2, url: 'https://a.example/i.png', final_url: 'https://a.example/i.png', link_type: 'image', status: 'redirect_error', status_code: 0, error: '', post_title: '', edit_link: '' }
];
const state = (extra) => ({ active: false, status: 'completed', total: 4, done: 4, percent: 100, started: 1, finished: 2, snapshot: { stats: {}, all_total: 2, total: 2, counts: { broken: 1 }, rows, pagination: '' }, ...extra });
const empty = { stats: {}, all_total: 0, total: 0, counts: {}, rows: [], pagination: '' };
const queue = [
	{ ok: true, body: { success: true, data: state({ active: true, status: 'scanning', done: 1, percent: 25 }) } },
	{ ok: false, body: { success: false, data: { message: 'Boom' } } },
	{ ok: true, body: { success: true, data: state({ active: true, status: 'scanning', snapshot: empty }) } },
	{ ok: true, body: { success: true, data: state() } }
];
const timers = [];
const sandbox = {
	window: null, document: doc, URL, URLSearchParams, Boolean, Number, String, Promise, Set, Math, Object, Array, JSON, Error, DOMParser: class { parseFromString() { return new El('div'); } },
	fetch: async () => { const next = queue.shift(); return { ok: next.ok, json: async () => next.body }; },
	setTimeout: (fn) => { timers.push(fn); return timers.length; }, clearTimeout: () => {}
};
doc.importNode = (n) => n;
sandbox.window = { urlsniffConfig: { ajaxUrl: '/ajax', nonce: 'n', strings }, setTimeout: sandbox.setTimeout, clearTimeout: sandbox.clearTimeout, addEventListener: () => {}, location: { href: 'http://site.example/wp-admin/admin.php?page=urlsniff' }, innerWidth: 1000, innerHeight: 800, requestAnimationFrame: (f) => f() };
vm.runInNewContext(script, sandbox);

const settle = () => new Promise((resolve) => setImmediate(resolve));
(async () => {
	await settle();
	const body = () => doc.querySelector('.urlsniff-table tbody');
	const label = () => doc.querySelector('.urlsniff-progress-label').textContent;
	const checkRows = () => {
		const [first, second] = body().children;
		assert.strictEqual(first.querySelector('.urlsniff-select-fix').attrs['aria-label'], `${strings.selectBrokenLink.replace('%s', 'https://a.example/x')}`, 'translated checkbox name');
		assert.strictEqual(first.querySelector('.urlsniff-fix-url').attrs['aria-label'], strings.replacementUrlFor.replace('%s', 'https://a.example/x'), 'translated replacement input name');
		assert.strictEqual(first.querySelector('.urlsniff-fix-url').placeholder, strings.replacementPlaceholder);
		assert.ok(first.textContent.includes(strings.redirectsTo.replace('%s', 'https://b.example/y')), 'translated redirect text');
		assert.ok(first.textContent.includes('404 · ' + strings.statusBroken), 'translated status badge');
		assert.ok(first.textContent.includes(strings.typeLink) && second.textContent.includes(strings.typeImage), 'translated types');
		assert.ok(second.textContent.includes(strings.statusRedirectError), 'translated underscore status');
		assert.ok(second.textContent.includes(strings.contentRemoved), 'translated content-removed label');
		const actions = first.querySelectorAll('button').map((b) => b.textContent);
		assert.deepStrictEqual(actions, [strings.actionRecheck, strings.actionEdit, strings.actionUnlink, strings.actionDismiss], 'translated row actions');
		assert.deepStrictEqual(second.querySelectorAll('button').map((b) => b.textContent), [strings.actionRecheck, strings.actionDismiss]);
		assert.strictEqual(first.cells[0].dataset.label, '', 'select column heading is empty text');
		assert.ok(first.cells[6].dataset.label === strings.columnActions, 'translated mobile actions label');
		assert.ok(!/(^|[^\]]) ?\b(Recheck|Unlink|Dismiss|Broken|Image)\b/.test(first.textContent.replace(/\[xx\] \w[\w ]*/g, '')), 'no untranslated English left in the row');
	};
	// 1. First live refresh while scanning.
	checkRows();
	assert.strictEqual(label(), strings.scanningProgressPercent.replace('%1$s', '1').replace('%2$s', '4').replace('%3$s', '25').replace('%%', '%').replace('%%', '%'), 'translated progress');
	assert.strictEqual(doc.querySelector('.urlsniff-result-count').textContent, strings.resultsSummary.replace('%1$s', '2').replace('%2$s', '1'));
	assert.ok(doc.querySelector('.urlsniff-footnote').textContent.includes(strings.privacyFootnote));

	// 2. A failed refresh shows the translated retry message.
	timers.shift()();
	await settle();
	assert.strictEqual(doc.querySelector('.urlsniff-notice').textContent, strings.retryAutomatically.replace('%s', 'Boom'), 'translated retry message');

	// 3. The retry rebuilds the list as empty: translated empty state.
	timers.shift()();
	await settle();
	assert.strictEqual(doc.querySelector('.urlsniff-empty').textContent, strings.noResults, 'translated empty state');
	assert.strictEqual(doc.querySelector('.urlsniff-notice'), null, 'the retry message is cleared after a good refresh');

	// 4. Rebuilt again after the scan finished: everything is still translated.
	timers.shift()();
	await settle();
	checkRows();
	assert.strictEqual(label(), strings.completedProgress.replace('%1$s', '4').replace('%2$s', '4'));
	console.log('localization.test.js: all checks passed');
})().catch((error) => { console.error(error); process.exit(1); });
