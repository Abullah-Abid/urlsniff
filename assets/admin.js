(function () {
	'use strict';
	const config = window.urlsniffConfig;
	if (!config) return;
	let generation = 0;
	let pollTimer = null;
	let starting = false;
	let scanActive = false;
	let scanStatus = 'ready';
	let refreshSequence = 0;
	let retryDelay = 5000;
	let pendingFixes = [];
	const request = async (action, values = {}) => {
		const body = new URLSearchParams({ action: 'urlsniff_' + action, nonce: config.nonce, ...values });
		const response = await fetch(config.ajaxUrl, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' }, body });
		let data;
		try { data = await response.json(); } catch (error) { throw new Error('The server returned an unreadable response.'); }
		if (!response.ok || !data.success) {
			const error = new Error(data.data?.message || 'Request failed.');
			error.code = data.data?.code || '';
			throw error;
		}
		return data.data;
	};
	const setMessage = (message, type = 'error') => {
		let notice = document.querySelector('.urlsniff-notice');
		if (!notice) { notice = document.createElement('div'); notice.className = 'urlsniff-notice'; document.querySelector('.urlsniff-wrap')?.prepend(notice); }
		notice.className = `notice notice-${type} urlsniff-notice`;
		notice.textContent = message;
	};
	const clearMessage = () => document.querySelector('.urlsniff-notice')?.remove();
	const updateControls = () => {
		const busy = scanActive || starting;
		const startButton = document.querySelector('.urlsniff-start');
		if (startButton) {
			startButton.disabled = busy;
			startButton.textContent = busy ? (scanStatus === 'preparing' ? config.strings.preparing : config.strings.scanning) : config.strings.startScan;
			if (busy) startButton.setAttribute('aria-busy', 'true');
			else startButton.removeAttribute('aria-busy');
		}
		const clearButton = document.querySelector('.urlsniff-clear-history');
		if (clearButton) clearButton.disabled = busy;
		document.querySelectorAll('.urlsniff-select-all,.urlsniff-select-fix,.urlsniff-fix-url').forEach((control) => { control.disabled = busy; });
		const reviewButton = document.querySelector('.urlsniff-review-fixes');
		if (reviewButton) {
			const fixes = selectedFixes();
			reviewButton.disabled = busy || !fixes.length || fixes.some((fix) => !fix.url);
		}
	};
	const startNewScan = async () => {
		const retryDelays = [1000, 2000, 4000, 8000, 16000, 30000];
		for (let attempt = 0; ; attempt++) {
			try {
				return await request('start_scan', currentFilters());
			} catch (error) {
				if (error.code !== 'urlsniff_scan_busy' || attempt >= retryDelays.length) throw error;
				setMessage(config.strings.waitingForScan, 'info');
				await new Promise((resolve) => window.setTimeout(resolve, retryDelays[attempt]));
			}
		}
	};
	const currentFilters = () => ({
		page: document.querySelector('.urlsniff-pagination .current')?.textContent || new URL(window.location.href).searchParams.get('paged') || '1',
		s: document.querySelector('#urlsniff-search')?.value || '',
		status: document.querySelector('.urlsniff-toolbar select[name="status"]')?.value || ''
	});
	const updateProgress = (state) => {
		const section = document.querySelector('.urlsniff-progress');
		const progress = document.querySelector('.urlsniff-progress progress');
		const label = document.querySelector('.urlsniff-progress-label');
		if (!label) return;
		scanActive = Boolean(state.active);
		scanStatus = state.status || 'ready';
		if (section) section.hidden = !(scanActive || ['completed', 'interrupted'].includes(scanStatus));
		updateControls();
		const total = Number(state.total) || 0;
		const done = Number(state.done) || 0;
		const percent = state.percent === null ? null : Number(state.percent);
		if (progress) {
			progress.hidden = total === 0;
			if (total > 0 && Number.isFinite(percent)) progress.value = Math.max(0, Math.min(100, percent));
			else progress.removeAttribute('value');
		}
		const labels = {
			ready: 'Ready to scan',
			preparing: 'Preparing scan',
			scanning: `Scanning ${done} of ${total} posts${Number.isFinite(percent) ? ` (${percent}%)` : ''}`,
			completed: total ? `Completed · ${done} of ${total} posts` : 'Completed · no content to scan',
			interrupted: `Scan interrupted · ${done} of ${total} posts completed`
		};
		label.textContent = labels[state.status] || labels.ready;
		if (state.history_error) setMessage(state.history_error);
		else if (state.schedule_error) setMessage(state.schedule_error);
		else if (state.status === 'interrupted' && state.error) setMessage(state.error);
		const exportLink = document.querySelector('.urlsniff-export');
		if (exportLink) {
			if (state.active) {
				exportLink.removeAttribute('href');
				exportLink.setAttribute('aria-disabled', 'true');
				exportLink.setAttribute('tabindex', '-1');
			} else {
				exportLink.href = exportLink.dataset.urlsniffHref;
				exportLink.removeAttribute('aria-disabled');
				exportLink.removeAttribute('tabindex');
			}
		}
	};
	const safeUrl = (value) => {
		try {
			const url = new URL(value);
			return ['http:', 'https:'].includes(url.protocol) ? url.href : '';
		} catch (error) { return ''; }
	};
	const selectedFixes = () => [...document.querySelectorAll('.urlsniff-select-fix:checked')].map((checkbox) => {
		const row = rowFor(checkbox);
		const input = row?.querySelector('.urlsniff-fix-url');
		const url = safeUrl(input?.value.trim() || '');
		return { id: row?.dataset.resultId || '', oldUrl: row?.querySelector('.urlsniff-url')?.textContent || '', url };
	});
	const makeButton = (label, className) => {
		const button = document.createElement('button');
		button.type = 'button';
		button.className = className;
		button.textContent = label;
		return button;
	};
	const labelTableCells = (table) => {
		if (!table) return;
		const labels = [...table.querySelectorAll('thead th')].map((heading) => heading.textContent.trim() || (heading.querySelector('input') ? 'Select' : ''));
		table.querySelectorAll('tbody tr').forEach((row) => {
			[...row.cells].forEach((cell, index) => {
				if (cell.colSpan < 2) cell.dataset.label = labels[index] || '';
			});
		});
	};
	const buildRow = (item) => {
		const row = document.createElement('tr');
		row.dataset.resultId = String(item.id);
		const fixable = item.status === 'broken' && item.link_type === 'link' && Boolean(item.edit_link);
		const selectCell = document.createElement('td');
		if (fixable) {
			const checkbox = document.createElement('input');
			checkbox.type = 'checkbox';
			checkbox.className = 'urlsniff-select-fix';
			checkbox.setAttribute('aria-label', `Select broken link ${item.url}`);
			selectCell.append(checkbox);
		}
		row.append(selectCell);
		const urlCell = document.createElement('td');
		const url = safeUrl(item.url);
		if (url) {
			const link = document.createElement('a');
			link.className = 'urlsniff-url';
			link.href = url;
			link.target = '_blank';
			link.rel = 'noopener noreferrer';
			link.textContent = item.url;
			urlCell.append(link);
		} else { urlCell.textContent = item.url || ''; }
		if (item.final_url && item.final_url !== item.url) {
			const redirected = document.createElement('small');
			redirected.textContent = `Redirects to ${item.final_url}`;
			urlCell.append(redirected);
		}
		row.append(urlCell);
		const contentCell = document.createElement('td');
		if (item.post_title && safeUrl(item.edit_link)) {
			const editLink = document.createElement('a');
			editLink.href = safeUrl(item.edit_link);
			editLink.textContent = item.post_title;
			contentCell.append(editLink);
		} else { contentCell.textContent = item.post_title || 'Content removed'; }
		row.append(contentCell);
		const typeCell = document.createElement('td');
		typeCell.textContent = item.link_type === 'image' ? 'Image' : 'Link';
		row.append(typeCell);
		const resultCell = document.createElement('td');
		const badge = document.createElement('span');
		const allowedStatuses = ['ok', 'broken', 'error', 'blocked', 'redirect_error'];
		const status = allowedStatuses.includes(item.status) ? item.status : 'error';
		badge.className = `urlsniff-badge urlsniff-status-${status}`;
		badge.textContent = `${Number(item.status_code) ? `${Number(item.status_code)} · ` : ''}${status.replace(/_/g, ' ')}`;
		resultCell.append(badge);
		if (item.error) { const error = document.createElement('small'); error.textContent = item.error; resultCell.append(error); }
		row.append(resultCell);
		const checkedCell = document.createElement('td');
		checkedCell.textContent = item.checked_at || '—';
		row.append(checkedCell);
		const fixCell = document.createElement('td');
		if (fixable) {
			const input = document.createElement('input');
			input.type = 'url';
			input.className = 'urlsniff-fix-url';
			input.placeholder = 'Enter a replacement URL';
			input.setAttribute('aria-label', `Proposed replacement for ${item.url}`);
			fixCell.append(input);
		}
		row.append(fixCell);
		const actions = document.createElement('td');
		actions.className = 'urlsniff-actions';
		actions.append(makeButton('Recheck', 'button-link urlsniff-recheck'));
		if (item.link_type === 'link') {
			actions.append(makeButton('Edit URL', 'button-link urlsniff-edit'));
			actions.append(makeButton('Unlink', 'button-link urlsniff-unlink'));
		}
		actions.append(makeButton('Dismiss', 'button-link-delete urlsniff-delete'));
		row.append(actions);
		return row;
	};
	const updateSnapshot = (snapshot) => {
		if (!snapshot) return;
		const resultsSection = document.querySelector('.urlsniff-results');
		if (resultsSection) resultsSection.hidden = Number(snapshot.all_total) === 0;
		const tbody = document.querySelector('.urlsniff-results .urlsniff-table-wrap .urlsniff-table tbody');
		if (!tbody) return;
		const rows = Array.isArray(snapshot.rows) ? snapshot.rows : [];
		if (rows.length) tbody.replaceChildren(...rows.map(buildRow));
		else {
			const empty = document.createElement('tr');
			const cell = document.createElement('td');
			cell.colSpan = 8;
			cell.className = 'urlsniff-empty';
			cell.textContent = 'No results match your filters. Start a scan to audit your content.';
			empty.append(cell);
			tbody.replaceChildren(empty);
		}
		labelTableCells(tbody.closest('table'));
		const count = document.querySelector('.urlsniff-result-count');
		if (count) count.textContent = `${snapshot.total} results · ${(snapshot.counts || {}).broken || 0} broken`;
		const footnote = document.querySelector('.urlsniff-footnote');
		if (footnote) footnote.textContent = `${snapshot.total} results · Checks run from your server. External sites receive standard HTTP requests; no audit data leaves this site.`;
		const pagination = document.querySelector('.urlsniff-pagination');
		if (pagination) {
			pagination.replaceChildren();
			if (snapshot.pagination) {
				const parsed = new DOMParser().parseFromString(snapshot.pagination, 'text/html');
				const links = parsed.querySelector('.tablenav-pages');
				if (links) pagination.append(document.importNode(links, true));
			}
		}
		updateControls();
	};
	const updateHistory = (history) => {
		const tbody = document.querySelector('.urlsniff-history-body');
		if (!tbody || !Array.isArray(history)) return;
		if (!history.length) {
			const empty = document.createElement('tr');
			const cell = document.createElement('td');
			cell.colSpan = 7;
			cell.className = 'urlsniff-empty';
			cell.textContent = 'Completed scans will appear here.';
			empty.append(cell);
			tbody.replaceChildren(empty);
			labelTableCells(tbody.closest('table'));
			return;
		}
		const rows = history.map((scan, index) => {
			const row = document.createElement('tr');
			const older = history[index + 1];
			const change = older ? Number(scan.broken_count) - Number(older.broken_count) : null;
			const values = [
				scan.finished_at || '',
				scan.status || '',
				`${Number(scan.completed_posts) || 0} / ${Number(scan.total_posts) || 0}`,
				String(Number(scan.result_count) || 0),
				String(Number(scan.broken_count) || 0),
				change === null ? '—' : `${change > 0 ? '+' : ''}${change}`,
				String(Number(scan.error_count) || 0)
			];
			values.forEach((value) => {
				const cell = document.createElement('td');
				cell.textContent = value;
				row.append(cell);
			});
			return row;
		});
		tbody.replaceChildren(...rows);
		labelTableCells(tbody.closest('table'));
	};
	const renderState = (state) => {
		updateProgress(state);
		updateSnapshot(state.snapshot);
		updateHistory(state.history);
	};
	const schedulePoll = (delay, runGeneration) => {
		window.clearTimeout(pollTimer);
		pollTimer = window.setTimeout(() => refresh(runGeneration), delay);
	};
	const refresh = async (runGeneration) => {
		const requestSequence = ++refreshSequence;
		try {
			const state = await request('progress', currentFilters());
			if (runGeneration !== generation || requestSequence !== refreshSequence) return;
			retryDelay = 5000;
			clearMessage();
			renderState(state);
			if (state.active) schedulePoll(retryDelay, runGeneration);
		} catch (error) {
			if (runGeneration !== generation || requestSequence !== refreshSequence) return;
			setMessage(`${error.message} UrlSniff will retry automatically.`);
			schedulePoll(Math.min(30000, retryDelay), runGeneration);
			retryDelay = Math.min(30000, retryDelay * 2);
		}
	};
	const rowFor = (button) => button.closest('[data-result-id]');
	document.addEventListener('change', (event) => {
		if (event.target.matches('.urlsniff-select-all')) {
			document.querySelectorAll('.urlsniff-select-fix').forEach((checkbox) => { checkbox.checked = event.target.checked; });
		}
		if (event.target.matches('.urlsniff-select-all,.urlsniff-select-fix,.urlsniff-fix-url')) updateControls();
	});
	document.addEventListener('input', (event) => {
		if (event.target.matches('.urlsniff-fix-url')) updateControls();
	});
	document.addEventListener('click', async (event) => {
		const button = event.target.closest('.urlsniff-start,.urlsniff-clear-history,.urlsniff-review-fixes,.urlsniff-cancel-fixes,.urlsniff-apply-fixes,.urlsniff-recheck,.urlsniff-unlink,.urlsniff-edit,.urlsniff-delete');
		if (!button) return;
		event.preventDefault();
		try {
			if (button.matches('.urlsniff-start')) {
				if (starting || !window.confirm(config.strings.confirmScan)) return;
				starting = true;
				button.disabled = true;
				generation++;
				window.clearTimeout(pollTimer);
				const runGeneration = generation;
				updateProgress({ active: true, status: 'preparing', total: 0, done: 0, percent: null });
				clearMessage();
				const state = await startNewScan();
				if (runGeneration === generation) {
					clearMessage();
					renderState(state);
					if (state.active) schedulePoll(3000, runGeneration);
				}
				return;
			}
			if (button.matches('.urlsniff-clear-history')) {
				if (scanActive || starting || !window.confirm(config.strings.confirmClearHistory)) return;
				button.disabled = true;
				const state = await request('clear_history');
				updateHistory(state.history);
				setMessage(state.message || config.strings.historyCleared, 'success');
				return;
			}
			if (button.matches('.urlsniff-review-fixes')) {
				pendingFixes = selectedFixes();
				if (!pendingFixes.length || pendingFixes.some((fix) => !fix.id || !fix.url)) {
					setMessage(config.strings.fixesSelectionRequired);
					return;
				}
				const dialog = document.querySelector('.urlsniff-fix-dialog');
				const list = dialog?.querySelector('.urlsniff-fix-preview');
				if (!dialog || !list || typeof dialog.showModal !== 'function') {
					throw new Error('Your browser cannot open the secure fix-review dialog.');
				}
				list.replaceChildren(...pendingFixes.map((fix) => {
					const item = document.createElement('li');
					item.textContent = `${fix.oldUrl} → ${fix.url}`;
					return item;
				}));
				dialog.showModal();
				return;
			}
			if (button.matches('.urlsniff-cancel-fixes')) {
				document.querySelector('.urlsniff-fix-dialog')?.close();
				pendingFixes = [];
				return;
			}
			if (button.matches('.urlsniff-apply-fixes')) {
				if (!pendingFixes.length || scanActive || starting) return;
				button.disabled = true;
				const state = await request('bulk_fix', { fixes: JSON.stringify(pendingFixes.map(({ id, url }) => ({ id, url }))) });
				renderState(state);
				if (state.active) schedulePoll(3000, generation);
				document.querySelector('.urlsniff-fix-dialog')?.close();
				pendingFixes = [];
				const failures = (state.fix_results || []).filter((fix) => !fix.success);
				const successes = (state.fix_results || []).length - failures.length;
				const details = failures.map((fix) => `${fix.url}: ${fix.message}`).join(' ');
				setMessage(`${config.strings.fixesApplied} ${successes} applied; ${failures.length} need attention. ${details}`.trim(), failures.length ? 'warning' : 'success');
				return;
			}
			const row = rowFor(button);
			if (!row) return;
			const id = row.dataset.resultId;
			if (button.matches('.urlsniff-recheck')) {
				await request('recheck', { id });
				await refresh(generation);
			} else if (button.matches('.urlsniff-unlink')) {
				if (!window.confirm(config.strings.confirmUnlink)) return;
				await request('unlink', { id });
				await refresh(generation);
			} else if (button.matches('.urlsniff-edit')) {
				const current = row.querySelector('.urlsniff-url')?.textContent || '';
				const url = window.prompt('Enter the replacement HTTP or HTTPS URL:', current);
				if (!url) return;
				const result = await request('edit_url', { id, url });
				setMessage(result.message);
				await refresh(generation);
			} else if (button.matches('.urlsniff-delete')) {
				if (!window.confirm(config.strings.confirmDelete)) return;
				await request('delete_result', { id });
				await refresh(generation);
			}
		} catch (error) {
			setMessage(error.message);
			if (button.matches('.urlsniff-start')) {
				await refresh(generation);
				setMessage(error.message);
			} else if (button.matches('.urlsniff-apply-fixes')) {
				await refresh(generation);
				setMessage(error.message);
			}
		}
		finally {
			if (button.matches('.urlsniff-start')) {
				starting = false;
				updateControls();
			} else if (button.matches('.urlsniff-clear-history')) {
				button.disabled = scanActive || starting;
			} else if (button.matches('.urlsniff-apply-fixes')) {
				button.disabled = false;
				updateControls();
			}
		}
	});
	document.querySelectorAll('.urlsniff-table').forEach(labelTableCells);
	if (document.querySelector('.urlsniff-progress')) refresh(generation);
}());
