(function () {
	'use strict';

	const cfg = window.nordwareAdmin || {
		homeUrl: '/',
		isSsl: false,
		isPlayground: false,
		cspPresets: {},
		copiedText: 'Copied',
		copyText: 'Copy URL',
		noHeadersText: '(No security headers currently enabled)'
	};

	const VALID_TABS = ['overview', 'stealth', 'headers', 'hardening'];
	const tabs = document.querySelectorAll('.nwsh-tab');
	const panels = document.querySelectorAll('.nwsh-panel');
	const activeTabInput = document.getElementById('nwsh-active-tab');
	const saveBar = document.getElementById('nwsh-save-bar');

	function activateTab(tabName) {
		const target = VALID_TABS.indexOf(tabName) !== -1 ? tabName : 'overview';

		tabs.forEach(function (tab) {
			const isMatch = tab.getAttribute('data-tab') === target;
			tab.classList.toggle('is-active', isMatch);
			tab.setAttribute('aria-selected', isMatch ? 'true' : 'false');
		});

		panels.forEach(function (panel) {
			const isMatch = panel.getAttribute('data-panel') === target;
			panel.classList.toggle('is-active', isMatch);
			if (isMatch) {
				panel.removeAttribute('hidden');
			} else {
				panel.setAttribute('hidden', 'hidden');
			}
		});

		if (activeTabInput) {
			activeTabInput.value = target;
		}

		if (saveBar) {
			if (target === 'overview') {
				saveBar.setAttribute('hidden', 'hidden');
			} else {
				saveBar.removeAttribute('hidden');
			}
		}
	}

	tabs.forEach(function (tab) {
		tab.addEventListener('click', function () {
			const name = tab.getAttribute('data-tab') || 'overview';
			activateTab(name);
			if (window.history && window.history.replaceState) {
				window.history.replaceState(null, '', '#' + name);
			}
		});
	});

	const initialHash = (window.location.hash || '').replace('#', '');
	activateTab(initialHash || 'overview');

	// Live Stealth Login URL preview + Copy button.
	const slugInput = document.getElementById('nwsh-stealth-slug');
	const urlPreview = document.getElementById('nwsh-login-url-preview');
	const copyBtn = document.getElementById('nwsh-copy-url');

	function sanitizeSlug(raw) {
		return String(raw || '')
			.toLowerCase()
			.replace(/[^a-z0-9-]/g, '')
			.replace(/-+/g, '-')
			.replace(/^-|-$/g, '');
	}

	if (slugInput && urlPreview) {
		slugInput.addEventListener('input', function () {
			const cleaned = sanitizeSlug(slugInput.value) || 'nord-access';
			urlPreview.textContent = cfg.homeUrl + cleaned + '/';
		});
	}

	if (copyBtn && urlPreview) {
		copyBtn.addEventListener('click', function () {
			const text = urlPreview.textContent || '';
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText(text).then(function () {
					copyBtn.textContent = cfg.copiedText;
					setTimeout(function () {
						copyBtn.textContent = cfg.copyText;
					}, 1600);
				}).catch(function () {});
			}
		});
	}

	// CSP conditional UI and live HTTP headers preview.
	const headersMaster = document.getElementById('nwsh-field-headers-enabled');
	const hstsToggle = document.getElementById('nwsh-field-header-hsts');
	const hstsSubdomainsToggle = document.getElementById('nwsh-field-header-hsts-subdomains');
	const xFrameSelect = document.getElementById('nwsh-header-x-frame');
	const nosniffToggle = document.getElementById('nwsh-field-header-nosniff');
	const referrerSelect = document.getElementById('nwsh-header-referrer');
	const permToggle = document.getElementById('nwsh-field-header-permissions');
	const coopToggle = document.getElementById('nwsh-field-header-coop');
	const cspModeSelect = document.getElementById('nwsh-csp-mode');
	const cspPresetSelect = document.getElementById('nwsh-csp-preset');
	const cspPresetRow = document.getElementById('nwsh-csp-preset-row');
	const cspCustomRow = document.getElementById('nwsh-csp-custom-row');
	const cspCustomInput = document.getElementById('nwsh-csp-custom');
	const headersPreview = document.getElementById('nwsh-headers-preview');

	function updateCspVisibility() {
		const mode = cspModeSelect ? cspModeSelect.value : 'off';
		const preset = cspPresetSelect ? cspPresetSelect.value : 'balanced';

		if (cspPresetRow) {
			cspPresetRow.style.display = mode === 'off' ? 'none' : '';
		}
		if (cspCustomRow) {
			cspCustomRow.style.display = mode !== 'off' && preset === 'custom' ? '' : 'none';
		}
	}

	function updateHeadersPreview() {
		if (!headersPreview) return;
		const codeEl = headersPreview.querySelector('code');
		if (!codeEl) return;

		if (headersMaster && !headersMaster.checked) {
			codeEl.textContent = cfg.noHeadersText;
			return;
		}

		const lines = [];
		if (hstsToggle && hstsToggle.checked && cfg.isSsl && !cfg.isPlayground) {
			const hstsValue = hstsSubdomainsToggle && hstsSubdomainsToggle.checked
				? 'max-age=31536000; includeSubDomains'
				: 'max-age=31536000';
			lines.push('Strict-Transport-Security: ' + hstsValue);
		}
		if (xFrameSelect && xFrameSelect.value !== 'off' && !cfg.isPlayground) {
			lines.push('X-Frame-Options: ' + xFrameSelect.value);
		}
		if (nosniffToggle && nosniffToggle.checked) {
			lines.push('X-Content-Type-Options: nosniff');
		}
		if (referrerSelect && referrerSelect.value) {
			lines.push('Referrer-Policy: ' + referrerSelect.value);
		}
		if (permToggle && permToggle.checked) {
			lines.push('Permissions-Policy: camera=(), microphone=(), geolocation=()');
		}
		if (coopToggle && coopToggle.checked && !cfg.isPlayground) {
			lines.push('Cross-Origin-Opener-Policy: same-origin-allow-popups');
		}

		const cspMode = cspModeSelect ? cspModeSelect.value : 'off';
		if (cspMode !== 'off') {
			const preset = cspPresetSelect ? cspPresetSelect.value : 'balanced';
			let policy = '';
			if (preset === 'custom') {
				policy = cspCustomInput ? cspCustomInput.value.replace(/[\r\n]+/g, ' ').trim() : '';
			} else if (cfg.cspPresets && cfg.cspPresets[preset]) {
				policy = cfg.cspPresets[preset];
			}
			if (policy) {
				if (cfg.isPlayground) {
					policy = policy.replace(
						/frame-ancestors\s+[^;]+/i,
						"frame-ancestors 'self' https://playground.wordpress.net https://*.wordpress.net"
					);
				}
				const headerName = cspMode === 'enforce'
					? 'Content-Security-Policy'
					: 'Content-Security-Policy-Report-Only';
				lines.push(headerName + ': ' + policy);
			}
		}

		codeEl.textContent = lines.length > 0 ? lines.join('\n') : cfg.noHeadersText;
	}

	[
		headersMaster,
		hstsToggle,
		hstsSubdomainsToggle,
		xFrameSelect,
		nosniffToggle,
		referrerSelect,
		permToggle,
		coopToggle,
		cspModeSelect,
		cspPresetSelect,
		cspCustomInput
	].forEach(function (el) {
		if (!el) return;
		el.addEventListener('change', function () {
			updateCspVisibility();
			updateHeadersPreview();
		});
		el.addEventListener('input', updateHeadersPreview);
	});

	updateCspVisibility();
})();
