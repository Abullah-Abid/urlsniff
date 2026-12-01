(function () {
	'use strict';
	const config = window.urlsniffConfig;
	if (!config) return;
	const request = async (action, values = {}) => {
		const body = new URLSearchParams({ action: 'urlsniff_' + action, nonce: config.nonce, ...values });
		const response = await fetch(config.ajaxUrl, { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' }, body });
		const data = await response.json();
		if (!response.ok || !data.success) throw new Error(data.data?.message || 'Request failed.');
		return data.data;
	};
	const rowFor = (button) => button.closest('[data-result-id]');
	const setMessage = (message) => {
		let notice = document.querySelector('.urlsniff-notice');
		if (!notice) { notice = document.createElement('div'); notice.className = 'notice urlsniff-notice'; document.querySelector('.urlsniff-wrap')?.prepend(notice); }
		notice.textContent = message;
	};
	const poll = async () => {
		try {
			const state = await request('progress');
			const progress = document.querySelector('.urlsniff-progress progress');
			const label = document.querySelector('.urlsniff-progress-label');
			if (progress) progress.value = state.percent;
			if (label) label.textContent = state.active ? `${state.done} of ${state.total} items (${state.percent}%)` : 'Scan complete';
			if (state.active) window.setTimeout(poll, 5000);
		} catch (error) { setMessage(error.message); }
	};
	document.addEventListener('click', async (event) => {
		const button = event.target.closest('.urlsniff-start,.urlsniff-recheck,.urlsniff-unlink,.urlsniff-edit,.urlsniff-delete');
		if (!button) return;
		event.preventDefault();
		try {
			if (button.matches('.urlsniff-start')) {
				if (!window.confirm(config.strings.confirmScan)) return;
				await request('start_scan'); poll(); return;
			}
			const row = rowFor(button);
			const id = row.dataset.resultId;
			if (button.matches('.urlsniff-recheck')) {
				const result = await request('recheck', { id });
				setMessage(`Recheck complete: ${result.code || 'No response'} · ${result.status}`);
				window.location.reload();
			} else if (button.matches('.urlsniff-unlink')) {
				if (!window.confirm(config.strings.confirmUnlink)) return;
				await request('unlink', { id }); row.remove();
			} else if (button.matches('.urlsniff-edit')) {
				const current = row.querySelector('.urlsniff-url')?.textContent || '';
				const url = window.prompt('Enter the replacement HTTP or HTTPS URL:', current);
				if (!url) return;
				const result = await request('edit_url', { id, url });
				setMessage(result.message); row.remove();
			} else if (button.matches('.urlsniff-delete')) {
				if (!window.confirm(config.strings.confirmDelete)) return;
				await request('delete_result', { id }); row.remove();
			}
		} catch (error) { setMessage(error.message); }
	});
	if (document.querySelector('.urlsniff-progress')) poll();
}());
