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
	let hasHistory = Number(document.querySelector('.urlsniff-clear-history')?.dataset.historyCount || 0) > 0;
	let latestHistoryRows = [];
	let olderHistoryRows = [];
	let historyNextBefore = 0;
	let historyHasMore = false;
	let historyLoading = false;
	let historyOlderLoaded = false;
	let actionMenu = null;
	let menuReturnRow = null;
	let actionDialogOpen = false;
	const recheckingIds = new Set();
	// Every user-facing string comes from the translated urlsniffConfig.strings; there are no English fallbacks here.
	const text = (key) => String(config.strings[key] ?? '');
	const format = (key, ...values) => text(key).replace(/%(?:(\d+)\$)?s/g, (match, position) => String(values[(position ? Number(position) : 1) - 1] ?? '')).replace(/%%/g, '%');
	const statusText = (status) => ({ ok: text('statusOk'), broken: text('statusBroken'), error: text('statusError'), blocked: text('statusBlocked'), redirect_error: text('statusRedirectError'), completed: text('statusCompleted'), interrupted: text('statusInterrupted') }[status] || String(status).replace(/_/g, ' '));
	const request = async (action, values = {}) => {
		const body = new URLSearchParams({ action: 'urlsniff_' + action, nonce: config.nonce, ...values });
		const response = await fetch(config.ajaxUrl, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' }, body });
		let data;
		try { data = await response.json(); } catch (error) { throw new Error(text('unreadableResponse')); }
		if (!response.ok || !data.success) {
			const error = new Error(data.data?.message || text('requestFailed'));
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
		if (clearButton) clearButton.disabled = busy || !hasHistory || historyLoading;
		const loadHistoryButton = document.querySelector('.urlsniff-load-history');
		if (loadHistoryButton) {
			loadHistoryButton.disabled = historyLoading || !historyHasMore;
			loadHistoryButton.textContent = historyLoading ? config.strings.loadingHistory : config.strings.loadOlderHistory;
		}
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
	const formatNumber = (value) => (Number(value) || 0).toLocaleString();
	const updateStats = (stats) => {
		if (!stats) return;
		['total', 'broken', 'healthy'].forEach((key) => {
			const element = document.querySelector(`[data-urlsniff-stat="${key}"]`);
			if (element) element.textContent = formatNumber(stats[key]);
		});
		const note = document.querySelector('.urlsniff-stat-note');
		if (note) {
			const other = Number(stats.other) || 0;
			note.hidden = other === 0;
			note.textContent = config.strings.includesInconclusive.replace('%s', formatNumber(other));
		}
	};
	const currentFilters = () => ({
		view: document.querySelector('.urlsniff-history-body') ? 'history' : 'dashboard',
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
		if (section) section.hidden = !scanActive;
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
			ready: text('readyToScan'),
			preparing: text('preparingScan'),
			scanning: Number.isFinite(percent) ? format('scanningProgressPercent', done, total, percent) : format('scanningProgress', done, total),
			completed: total ? format('completedProgress', done, total) : text('completedNoContent'),
			interrupted: format('interruptedProgress', done, total)
		};
		label.textContent = labels[state.status] || labels.ready;
		const latestMeta = document.querySelector('.urlsniff-latest-meta');
		if (latestMeta) {
			if (state.active) latestMeta.textContent = config.strings.scanInProgress;
			else if (state.finished_label) latestMeta.textContent = config.strings.latestFinished.replace('%s', state.finished_label);
		}
		if (state.history_error) setMessage(state.history_error);
		else if (state.schedule_error) setMessage(state.schedule_error);
		else if (state.status === 'interrupted' && state.error) setMessage(state.error);
		else if (state.replace_error) setMessage(state.replace_error);
		const exportLink = document.querySelector('.urlsniff-export');
		if (exportLink) {
			// While a replacement is staged, the previous audit still owns the results and can be exported.
			if (state.active && !state.pending_commit) {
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
	const showActionDialog = (options) => new Promise((resolve, reject) => {
		const dialog = document.querySelector('.urlsniff-action-dialog');
		if (!dialog || typeof dialog.showModal !== 'function') {
			reject(new Error(config.strings.dialogUnavailable));
			return;
		}
		if (dialog.open || actionDialogOpen) {
			reject(new Error(config.strings.dialogUnavailable));
			return;
		}
		const title = dialog.querySelector('#urlsniff-action-dialog-title');
		const message = dialog.querySelector('#urlsniff-action-dialog-message');
		const label = dialog.querySelector('.urlsniff-action-dialog-label');
		const input = dialog.querySelector('.urlsniff-action-dialog-input');
		const error = dialog.querySelector('.urlsniff-action-dialog-error');
		const cancelButton = dialog.querySelector('.urlsniff-action-dialog-cancel');
		const confirmButton = dialog.querySelector('.urlsniff-action-dialog-confirm');
		const hasInput = Object.prototype.hasOwnProperty.call(options, 'value');
		if (!title || !message || !label || !input || !error || !cancelButton || !confirmButton) {
			reject(new Error(config.strings.dialogUnavailable));
			return;
		}
		title.textContent = options.title;
		message.textContent = options.message;
		label.textContent = options.inputLabel || '';
		label.hidden = !hasInput;
		input.hidden = !hasInput;
		input.value = hasInput ? options.value : '';
		input.setAttribute('aria-invalid', 'false');
		error.textContent = '';
		error.hidden = true;
		cancelButton.textContent = config.strings.cancelAction;
		confirmButton.textContent = options.confirmLabel;
		confirmButton.classList.toggle('urlsniff-dialog-danger', Boolean(options.danger));
		cancelButton.onclick = () => dialog.close('cancel');
		confirmButton.onclick = () => {
			if (hasInput) {
				const value = safeUrl(input.value.trim());
				if (!value) {
					error.textContent = config.strings.invalidUrl;
					error.hidden = false;
					input.setAttribute('aria-invalid', 'true');
					input.focus();
					return;
				}
				input.value = value;
			}
			dialog.close('confirm');
		};
		input.onkeydown = (event) => {
			if (hasInput && event.key === 'Enter') {
				event.preventDefault();
				confirmButton.click();
			}
		};
		dialog.returnValue = 'cancel';
		try {
			dialog.showModal();
		} catch (error) {
			reject(error);
			return;
		}
		actionDialogOpen = true;
		dialog.addEventListener('close', () => {
			actionDialogOpen = false;
			resolve({ confirmed: dialog.returnValue === 'confirm', value: input.value.trim() });
		}, { once: true });
		if (hasInput) {
			input.focus();
			input.select();
		} else {
			cancelButton.focus();
		}
	});
	const rowFor = (element) => {
		const menu = element.closest('.urlsniff-action-menu');
		if (menu) return [...document.querySelectorAll('.urlsniff-results tbody tr[data-result-id]')].find((item) => item.dataset.resultId === menu.dataset.resultId) || null;
		return element.closest('[data-result-id]');
	};
	const setRowRechecking = (row, rechecking) => {
		if (rechecking) {
			if (row.classList.contains('urlsniff-row-rechecking')) return;
			recheckingIds.add(row.dataset.resultId);
			row.classList.add('urlsniff-row-rechecking');
			row.setAttribute('aria-disabled', 'true');
			[...row.cells].forEach((cell) => { cell.hidden = true; });
			const status = document.createElement('td');
			status.className = 'urlsniff-recheck-status';
			status.colSpan = 6;
			status.setAttribute('role', 'status');
			status.textContent = config.strings.rechecking;
			row.append(status);
			row.setAttribute('aria-busy', 'true');
			return;
		}
		row.querySelector('.urlsniff-recheck-status')?.remove();
		[...row.cells].forEach((cell) => { cell.hidden = false; });
		row.classList.remove('urlsniff-row-rechecking');
		row.removeAttribute('aria-busy');
		row.removeAttribute('aria-disabled');
		recheckingIds.delete(row.dataset.resultId);
	};
	const selectedFixes = () => [...document.querySelectorAll('.urlsniff-select-fix:checked')].filter((checkbox) => !checkbox.closest('tr')?.classList.contains('urlsniff-row-rechecking')).map((checkbox) => {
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
	const addRowActions = (container, linkType, surface) => {
		const addAction = (label, action, type) => {
			const button = makeButton(label, `button button-small urlsniff-${surface}-action urlsniff-action-${type} urlsniff-${action}`);
			if (surface === 'menu') button.setAttribute('role', 'menuitem');
			container.append(button);
		};
		addAction(text('actionRecheck'), 'recheck', 'recheck');
		if (linkType === 'link') {
			addAction(text('actionEdit'), 'edit', 'edit');
			addAction(text('actionUnlink'), 'unlink', 'unlink');
		}
		addAction(text('actionDismiss'), 'delete', 'dismiss');
	};
	const closeActionMenu = (restoreFocus = false) => {
		if (!actionMenu || actionMenu.hidden) return;
		actionMenu.hidden = true;
		actionMenu.removeAttribute('data-result-id');
		if (restoreFocus && menuReturnRow?.isConnected) menuReturnRow.focus();
		menuReturnRow = null;
	};
	const getActionMenu = () => {
		if (actionMenu) return actionMenu;
		actionMenu = document.createElement('div');
		actionMenu.className = 'urlsniff-action-menu';
		actionMenu.setAttribute('role', 'menu');
		actionMenu.setAttribute('aria-label', text('resultActions'));
		actionMenu.hidden = true;
		document.querySelector('.urlsniff-results')?.append(actionMenu);
		actionMenu.addEventListener('keydown', (event) => {
			const items = [...actionMenu.querySelectorAll('[role="menuitem"]')];
			const current = items.indexOf(document.activeElement);
			let next = current;
			if (event.key === 'ArrowDown') next = (current + 1) % items.length;
			else if (event.key === 'ArrowUp') next = (current - 1 + items.length) % items.length;
			else if (event.key === 'Home') next = 0;
			else if (event.key === 'End') next = items.length - 1;
			else if (event.key === 'Tab') { closeActionMenu(false); return; }
			else return;
			event.preventDefault();
			items[next]?.focus();
		});
		return actionMenu;
	};
	const openActionMenu = (row, x, y, focusFirst = false) => {
		const menu = getActionMenu();
		if (!menu || !row) return;
		menu.replaceChildren();
		menu.dataset.resultId = row.dataset.resultId;
		addRowActions(menu, row.dataset.linkType, 'menu');
		menuReturnRow = row;
		menu.hidden = false;
		menu.style.left = '0px';
		menu.style.top = '0px';
		const bounds = menu.getBoundingClientRect();
		menu.style.left = `${Math.max(8, Math.min(x, window.innerWidth - bounds.width - 8))}px`;
		menu.style.top = `${Math.max(8, Math.min(y, window.innerHeight - bounds.height - 8))}px`;
		if (focusFirst) menu.querySelector('[role="menuitem"]')?.focus();
	};
	const labelTableCells = (table) => {
		if (!table) return;
		const labels = [...table.querySelectorAll('thead th')].map((heading) => heading.textContent.trim() || (heading.querySelector('input') ? text('columnSelect') : ''));
		table.querySelectorAll('tbody tr').forEach((row) => {
			if (row.matches('[data-result-id]')) {
				row.tabIndex = 0;
				row.setAttribute('aria-haspopup', 'menu');
				row.setAttribute('aria-keyshortcuts', 'Shift+F10');
			}
			[...row.cells].forEach((cell, index) => {
				if (cell.colSpan < 2) cell.dataset.label = labels[index] || '';
				if (cell.classList.contains('urlsniff-mobile-actions')) cell.dataset.label = text('columnActions');
			});
		});
	};
	const buildRow = (item) => {
		const row = document.createElement('tr');
		row.dataset.resultId = String(item.id);
		row.dataset.linkType = item.link_type;
		const fixable = item.status === 'broken' && item.link_type === 'link' && Boolean(item.edit_link);
		const selectCell = document.createElement('td');
		if (fixable) {
			const checkbox = document.createElement('input');
			checkbox.type = 'checkbox';
			checkbox.className = 'urlsniff-select-fix';
			checkbox.setAttribute('aria-label', format('selectBrokenLink', item.url));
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
			redirected.textContent = format('redirectsTo', item.final_url);
			urlCell.append(redirected);
		}
		row.append(urlCell);
		const contentCell = document.createElement('td');
		if (item.post_title && safeUrl(item.edit_link)) {
			const editLink = document.createElement('a');
			editLink.href = safeUrl(item.edit_link);
			editLink.textContent = item.post_title;
			contentCell.append(editLink);
		} else { contentCell.textContent = item.post_title || text('contentRemoved'); }
		row.append(contentCell);
		const typeCell = document.createElement('td');
		typeCell.textContent = item.link_type === 'image' ? text('typeImage') : text('typeLink');
		row.append(typeCell);
		const resultCell = document.createElement('td');
		const badge = document.createElement('span');
		const allowedStatuses = ['ok', 'broken', 'error', 'blocked', 'redirect_error'];
		const status = allowedStatuses.includes(item.status) ? item.status : 'error';
		badge.className = `urlsniff-badge urlsniff-status-${status}`;
		badge.textContent = `${Number(item.status_code) ? `${Number(item.status_code)} · ` : ''}${statusText(status)}`;
		resultCell.append(badge);
		if (item.error) { const error = document.createElement('small'); error.textContent = item.error; resultCell.append(error); }
		row.append(resultCell);
		const fixCell = document.createElement('td');
		if (fixable) {
			const input = document.createElement('input');
			input.type = 'url';
			input.className = 'urlsniff-fix-url';
			input.placeholder = text('replacementPlaceholder');
			input.setAttribute('aria-label', format('replacementUrlFor', item.url));
			fixCell.append(input);
		}
		row.append(fixCell);
		const actionsCell = document.createElement('td');
		actionsCell.className = 'urlsniff-mobile-actions';
		const actions = document.createElement('div');
		actions.className = 'urlsniff-mobile-action-buttons';
		addRowActions(actions, item.link_type, 'mobile');
		actionsCell.append(actions);
		row.append(actionsCell);
		return row;
	};
	const updateSnapshot = (snapshot) => {
		if (!snapshot) return;
		updateStats(snapshot.stats);
		closeActionMenu(false);
		const resultsSection = document.querySelector('.urlsniff-results');
		if (resultsSection) {
			resultsSection.dataset.resultCount = String(Number(snapshot.all_total) || 0);
			resultsSection.hidden = Number(snapshot.all_total) === 0;
		}
		const tbody = document.querySelector('.urlsniff-results .urlsniff-table-wrap .urlsniff-table tbody');
		if (!tbody) return;
		const rows = Array.isArray(snapshot.rows) ? snapshot.rows : [];
		if (rows.length) {
			const resultRows = rows.map(buildRow);
			tbody.replaceChildren(...resultRows);
			resultRows.forEach((row) => {
				if (recheckingIds.has(row.dataset.resultId)) setRowRechecking(row, true);
			});
		}
		else {
			const empty = document.createElement('tr');
			const cell = document.createElement('td');
			cell.colSpan = 6;
			cell.className = 'urlsniff-empty';
			cell.textContent = text('noResults');
			empty.append(cell);
			tbody.replaceChildren(empty);
		}
		labelTableCells(tbody.closest('table'));
		const count = document.querySelector('.urlsniff-result-count');
		if (count) {
			const filters = [];
			const search = document.querySelector('#urlsniff-search')?.value.trim();
			const status = document.querySelector('.urlsniff-toolbar select[name="status"]')?.value;
			if (search) filters.push(format('searchFilterValue', search));
			if (status) filters.push(format('statusFilterValue', statusText(status)));
			const filterSummary = filters.length ? ` · ${filters.join(' · ')}` : '';
			count.textContent = `${format('resultsSummary', snapshot.total, (snapshot.counts || {}).broken || 0)}${filterSummary}`;
		}
		const footnote = document.querySelector('.urlsniff-footnote');
		if (footnote) footnote.textContent = format('footnote', snapshot.total, text('privacyFootnote'));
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
		if (!tbody || !history || !Array.isArray(history.rows)) return;
		const previousLatestRows = latestHistoryRows;
		latestHistoryRows = history.rows;
		if (!historyOlderLoaded) {
			historyHasMore = Boolean(history.has_more);
			historyNextBefore = Number(history.next_before_id) || 0;
		} else if (latestHistoryRows.length) {
			const firstLatestId = Math.min(...latestHistoryRows.map((scan) => Number(scan.id) || 0));
			const retainedRows = new Map();
			[...olderHistoryRows, ...previousLatestRows].forEach((scan) => retainedRows.set(Number(scan.id), scan));
			olderHistoryRows = [...retainedRows.values()].filter((scan) => Number(scan.id) < firstLatestId);
		}
		if (!latestHistoryRows.length && !history.has_more) {
			latestHistoryRows = [];
			olderHistoryRows = [];
			historyHasMore = false;
			historyNextBefore = 0;
			historyOlderLoaded = false;
		}
		renderHistory();
	};
	const renderHistory = () => {
		const tbody = document.querySelector('.urlsniff-history-body');
		if (!tbody) return;
		const uniqueRows = new Map();
		[...latestHistoryRows, ...olderHistoryRows].forEach((scan) => uniqueRows.set(Number(scan.id), scan));
		const history = [...uniqueRows.values()].sort((first, second) => Number(second.id) - Number(first.id));
		hasHistory = history.length > 0 || historyHasMore;
		const clearButton = document.querySelector('.urlsniff-clear-history');
		if (clearButton) clearButton.dataset.historyCount = hasHistory ? '1' : '0';
		const loadButton = document.querySelector('.urlsniff-load-history');
		if (loadButton) {
			loadButton.dataset.beforeId = String(historyNextBefore);
			loadButton.hidden = !historyHasMore;
		}
		if (!history.length) {
			const empty = document.createElement('tr');
			const cell = document.createElement('td');
			cell.colSpan = 7;
			cell.className = 'urlsniff-empty';
			cell.textContent = config.strings.completedScansEmpty;
			empty.append(cell);
			tbody.replaceChildren(empty);
			labelTableCells(tbody.closest('table'));
			updateControls();
			return;
		}
		const rows = history.map((scan) => {
			const row = document.createElement('tr');
			const change = scan.broken_change;
			const values = [
				scan.finished_at || '',
				scan.status ? statusText(scan.status) : '',
				`${Number(scan.completed_posts) || 0} / ${Number(scan.total_posts) || 0}`,
				String(Number(scan.result_count) || 0),
				String(Number(scan.broken_count) || 0),
				change === null ? config.strings.historyChangeUnavailable : `${change >= 0 ? '+' : ''}${change}`,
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
		updateControls();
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
			setMessage(format('retryAutomatically', error.message));
			schedulePoll(Math.min(30000, retryDelay), runGeneration);
			retryDelay = Math.min(30000, retryDelay * 2);
		}
	};
	document.addEventListener('change', (event) => {
		if (event.target.matches('.urlsniff-select-all')) {
			document.querySelectorAll('.urlsniff-select-fix').forEach((checkbox) => {
				if (!checkbox.closest('tr')?.classList.contains('urlsniff-row-rechecking')) checkbox.checked = event.target.checked;
			});
		}
		if (event.target.matches('.urlsniff-select-all,.urlsniff-select-fix,.urlsniff-fix-url')) updateControls();
	});
	document.addEventListener('input', (event) => {
		if (event.target.matches('.urlsniff-fix-url')) updateControls();
	});
	document.addEventListener('contextmenu', (event) => {
		if (event.target.closest('input,button,select,textarea,[contenteditable="true"]')) return;
		const row = event.target.closest('.urlsniff-results tbody tr[data-result-id]');
		if (!row) return;
		if (window.matchMedia('(max-width: 782px)').matches) {
			event.preventDefault();
			return;
		}
		event.preventDefault();
		if (row.classList.contains('urlsniff-row-rechecking')) return;
		const keyboard = event.clientX === 0 && event.clientY === 0;
		const bounds = row.getBoundingClientRect();
		openActionMenu(row, keyboard ? bounds.left : event.clientX, keyboard ? bounds.top : event.clientY, keyboard);
	});
	document.addEventListener('keydown', (event) => {
		if (window.matchMedia('(max-width: 782px)').matches) return;
		if (actionMenu && !actionMenu.hidden && event.key === 'Escape') {
			event.preventDefault();
			closeActionMenu(true);
			return;
		}
		if (event.key !== 'ContextMenu' && event.key !== 'Apps' && !(event.shiftKey && event.key === 'F10')) return;
		if (event.target.closest('input,button,select,textarea,[contenteditable="true"]')) return;
		const row = event.target.closest('.urlsniff-results tbody tr[data-result-id]');
		if (!row) return;
		event.preventDefault();
		if (row.classList.contains('urlsniff-row-rechecking')) return;
		const bounds = row.getBoundingClientRect();
		openActionMenu(row, bounds.left, bounds.top, true);
	});
	document.addEventListener('scroll', () => closeActionMenu(false), true);
	window.addEventListener('resize', () => closeActionMenu(false));
	document.addEventListener('click', async (event) => {
		if (actionMenu && !actionMenu.hidden && !actionMenu.contains(event.target)) closeActionMenu(false);
		const button = event.target.closest('.urlsniff-start,.urlsniff-clear-history,.urlsniff-load-history,.urlsniff-review-fixes,.urlsniff-cancel-fixes,.urlsniff-apply-fixes,.urlsniff-recheck,.urlsniff-unlink,.urlsniff-edit,.urlsniff-delete');
		if (!button) return;
		event.preventDefault();
		try {
			if (button.matches('.urlsniff-start')) {
				const resultCount = Number(document.querySelector('.urlsniff-results')?.dataset.resultCount || 0);
				if (starting) return;
				if (resultCount > 0) {
					const choice = await showActionDialog({
						title: config.strings.scanDialogTitle,
						message: config.strings.confirmScan,
						confirmLabel: config.strings.startNewScan
					});
					if (!choice.confirmed) return;
				}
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
				if (scanActive || starting) return;
				const choice = await showActionDialog({
					title: config.strings.clearHistoryDialogTitle,
					message: config.strings.confirmClearHistory,
					confirmLabel: config.strings.clearHistoryAction,
					danger: true
				});
				if (!choice.confirmed) return;
				button.disabled = true;
				const state = await request('clear_history');
				updateHistory(state.history);
				setMessage(state.message || config.strings.historyCleared, 'success');
				return;
			}
			if (button.matches('.urlsniff-load-history')) {
				if (historyLoading || !historyHasMore || !historyNextBefore) return;
				historyLoading = true;
				updateControls();
				const state = await request('history_page', { before: String(historyNextBefore) });
				const page = state.history;
				const existing = new Set([...latestHistoryRows, ...olderHistoryRows].map((scan) => Number(scan.id)));
				olderHistoryRows.push(...page.rows.filter((scan) => !existing.has(Number(scan.id))));
				historyHasMore = Boolean(page.has_more);
				historyNextBefore = Number(page.next_before_id) || 0;
				historyOlderLoaded = true;
				renderHistory();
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
					throw new Error(text('fixDialogUnavailable'));
				}
				list.replaceChildren(...pendingFixes.map((fix) => {
					const item = document.createElement('li');
					item.textContent = format('fixPreviewItem', fix.oldUrl, fix.url);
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
				const details = failures.map((fix) => format('fixFailureDetail', fix.url, fix.message)).join(' ');
				setMessage(`${text('fixesApplied')} ${format('fixesSummary', successes, failures.length)} ${details}`.trim(), failures.length ? 'warning' : 'success');
				return;
			}
			const row = rowFor(button);
			if (!row) return;
			closeActionMenu(true);
			const id = row.dataset.resultId;
			if (button.matches('.urlsniff-recheck')) {
				if (recheckingIds.has(id)) return;
				setRowRechecking(row, true);
				try {
					await request('recheck', { id });
					await refresh(generation);
				} finally {
					const currentRow = [...document.querySelectorAll('.urlsniff-results tbody tr[data-result-id]')].find((item) => item.dataset.resultId === id);
					if (currentRow) setRowRechecking(currentRow, false);
					else recheckingIds.delete(id);
				}
			} else if (button.matches('.urlsniff-unlink')) {
				const choice = await showActionDialog({
					title: config.strings.unlinkDialogTitle,
					message: config.strings.confirmUnlink,
					confirmLabel: config.strings.unlinkAction,
					danger: true
				});
				if (!choice.confirmed) return;
				await request('unlink', { id });
				await refresh(generation);
			} else if (button.matches('.urlsniff-edit')) {
				const current = row.querySelector('.urlsniff-url')?.textContent || '';
				const choice = await showActionDialog({
					title: config.strings.editUrlDialogTitle,
					message: config.strings.editUrlPrompt,
					inputLabel: config.strings.replacementUrlLabel,
					confirmLabel: config.strings.saveUrl,
					value: current
				});
				if (!choice.confirmed) return;
				const result = await request('edit_url', { id, url: choice.value });
				setMessage(result.message);
				await refresh(generation);
			} else if (button.matches('.urlsniff-delete')) {
				const choice = await showActionDialog({
					title: config.strings.dismissDialogTitle,
					message: config.strings.confirmDelete,
					confirmLabel: config.strings.dismissAction,
					danger: true
				});
				if (!choice.confirmed) return;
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
				updateControls();
			} else if (button.matches('.urlsniff-load-history')) {
				historyLoading = false;
				updateControls();
			} else if (button.matches('.urlsniff-apply-fixes')) {
				button.disabled = false;
				updateControls();
			}
		}
	});
	document.querySelectorAll('.urlsniff-table').forEach(labelTableCells);
	if (document.querySelector('.urlsniff-progress')) refresh(generation);
}());
