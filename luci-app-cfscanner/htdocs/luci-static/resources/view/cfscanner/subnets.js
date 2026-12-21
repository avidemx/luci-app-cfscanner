'use strict';
'require view';
'require rpc';
'require uci';
'require ui';
'require dom';

var callSubnets = rpc.declare({
	object: 'cfscanner',
	method: 'subnets',
	expect: { '': {} }
});

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

function parseLines(text) {
	return String(text || '')
		.split(/\r?\n/)
		.map(function(l) { return l.trim(); })
		.filter(function(l) { return l && l.charAt(0) !== '#'; });
}

function estimateIps(entry) {
	var parts = String(entry || '').trim().split('/');
	if (parts.length === 1)
		return /^\d{1,3}(\.\d{1,3}){3}$/.test(parts[0]) ? 1 : 0;
	if (parts.length === 2 && /^\d+$/.test(parts[1])) {
		var mask = parseInt(parts[1], 10);
		if (mask >= 0 && mask <= 32)
			return Math.pow(2, 32 - mask);
	}
	return 0;
}

return view.extend({
	handleSaveApply: null,
	handleReset: null,
	catalog: { cloudflare: [], cloudfront: [] },
	selected: { cloudflare: {}, cloudfront: {} },
	mode: 'cloudflare',
	manualText: '',

	load: function() {
		return Promise.all([
			callSubnets(),
			uci.load('cfscanner')
		]);
	},

	renderChecklist: function() {
		var self = this;
		var grid = document.getElementById('cfscanner-cidr-grid');
		var summary = document.getElementById('cfscanner-cidr-summary');
		var filterEl = document.getElementById('cfscanner-cidr-filter');
		if (!grid)
			return;

		var list = this.catalog[this.mode] || [];
		var chosen = this.selected[this.mode] || {};
		var filter = filterEl ? filterEl.value.trim().toLowerCase() : '';
		var selectedCount = 0;
		var selectedIps = 0;

		list.forEach(function(cidr) {
			if (chosen[cidr]) {
				selectedCount += 1;
				selectedIps += estimateIps(cidr);
			}
		});

		if (summary)
			dom.content(summary, selectedCount + ' of ' + list.length + ' CIDRs selected (' + selectedIps.toLocaleString() + ' IPs)');

		var items = list.filter(function(cidr) {
			return !filter || cidr.toLowerCase().indexOf(filter) !== -1;
		}).map(function(cidr) {
			var cb = E('input', {
				'type': 'checkbox',
				'checked': chosen[cidr] ? 'checked' : null,
				'change': function(ev) {
					if (ev.target.checked)
						chosen[cidr] = true;
					else
						delete chosen[cidr];
					self.renderChecklist();
				}
			});
			return E('label', {
				'style': 'display:flex;align-items:center;gap:6px;padding:6px 8px;border:1px solid #d8dce0;border-radius:3px;cursor:pointer;background:' + (chosen[cidr] ? '#eef5fc;' : '#ffffff;')
			}, [
				cb,
				E('span', { 'style': 'display:flex;flex-direction:column;line-height:1.25;' }, [
					E('code', { 'style': 'font-size:12px;' }, cidr),
					E('small', { 'style': 'font-size:11px;color:#5f6770;' }, estimateIps(cidr).toLocaleString() + ' IPs')
				])
			]);
		});

		dom.content(grid, items.length ? items : E('div', { 'style': 'color:#5f6770;padding:8px;' }, _('No CIDRs match your filter.')));
	},

	updateModePanels: function() {
		var checklist = document.getElementById('cfscanner-checklist-panel');
		var manual = document.getElementById('cfscanner-manual-panel');
		if (this.mode === 'manual') {
			if (checklist) checklist.style.display = 'none';
			if (manual) manual.style.display = 'block';
		} else {
			if (checklist) checklist.style.display = 'block';
			if (manual) manual.style.display = 'none';
			this.renderChecklist();
		}
	},

	handleSave: function() {
		var manualEl = document.getElementById('cfscanner-manual-input');
		this.manualText = manualEl ? manualEl.value.trim() : this.manualText;

		var cfSelected = Object.keys(this.selected.cloudflare);
		var frontSelected = Object.keys(this.selected.cloudfront);

		if (this.mode === 'cloudflare' && cfSelected.length === 0) {
			ui.addNotification(null, E('p', {}, _('Select at least 1 CIDR from the Cloudflare IP list.')), 'error');
			return Promise.resolve();
		}
		if (this.mode === 'cloudfront' && frontSelected.length === 0) {
			ui.addNotification(null, E('p', {}, _('Select at least 1 CIDR from the CloudFront IP list.')), 'error');
			return Promise.resolve();
		}
		if (this.mode === 'manual' && !this.manualText) {
			ui.addNotification(null, E('p', {}, _('Enter at least 1 IP address or CIDR in Manual Input.')), 'error');
			return Promise.resolve();
		}

		uci.set('cfscanner', 'main', 'subnet_source_mode', this.mode);
		if (this.mode === 'cloudflare') {
			uci.set('cfscanner', 'main', 'selected_cloudflare_cidrs', cfSelected.join(','));
			uci.unset('cfscanner', 'main', 'selected_cloudfront_cidrs');
		} else if (this.mode === 'cloudfront') {
			uci.set('cfscanner', 'main', 'selected_cloudfront_cidrs', frontSelected.join(','));
			uci.unset('cfscanner', 'main', 'selected_cloudflare_cidrs');
		} else {
			uci.set('cfscanner', 'main', 'manual_subnets', this.manualText);
		}

		var savedSummary = this.mode === 'cloudflare'
			? cfSelected.length + ' Cloudflare CIDRs'
			: (this.mode === 'cloudfront' ? frontSelected.length + ' CloudFront CIDRs' : 'Manual Input');

		return uci.save().then(function() {
			return callUciCommit('cfscanner');
		}).then(function() {
			uci.unload('cfscanner');
			return uci.load('cfscanner');
		}).then(function() {
			if (ui && ui.changes && typeof ui.changes.update === 'function')
				ui.changes.update();
			var noticeNode = ui.addNotification(null, E('p', {}, _('Subnet Source saved: ') + savedSummary + '. Start a scan from the Dashboard tab.'), 'info');
			if (noticeNode) {
				window.setTimeout(function() {
					if (noticeNode.parentNode)
						noticeNode.parentNode.removeChild(noticeNode);
				}, 2500);
			}
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('Unable to save Subnet Source: ') + (err && err.message ? err.message : String(err))), 'error');
		});
	},

	render: function(data) {
		var self = this;
		var lists = data[0] || {};
		this.catalog.cloudflare = parseLines(lists.cloudflare);
		this.catalog.cloudfront = parseLines(lists.cloudfront);

		this.mode = uci.get('cfscanner', 'main', 'subnet_source_mode') || 'cloudflare';
		this.manualText = uci.get('cfscanner', 'main', 'manual_subnets') || '';

		var toList = function(val) {
			if (Array.isArray(val))
				return val.map(function(v) { return String(v).trim(); }).filter(Boolean);
			if (typeof val === 'string' && val.trim())
				return val.split(/[\s,]+/).map(function(v) { return v.trim(); }).filter(Boolean);
			return [];
		};

		var savedCf = toList(uci.get('cfscanner', 'main', 'selected_cloudflare_cidrs'));
		var savedFront = toList(uci.get('cfscanner', 'main', 'selected_cloudfront_cidrs'));

		this.selected.cloudflare = {};
		this.selected.cloudfront = {};

		(savedCf.length ? savedCf : this.catalog.cloudflare).forEach(function(cidr) {
			if (self.catalog.cloudflare.indexOf(cidr) !== -1)
				self.selected.cloudflare[cidr] = true;
		});
		(savedFront.length ? savedFront : this.catalog.cloudfront).forEach(function(cidr) {
			if (self.catalog.cloudfront.indexOf(cidr) !== -1)
				self.selected.cloudfront[cidr] = true;
		});

		var makeRadio = function(value, labelText) {
			return E('label', { 'style': 'display:flex;align-items:center;gap:6px;margin-right:16px;cursor:pointer;' }, [
				E('input', {
					'type': 'radio',
					'name': 'subnet_source_mode',
					'value': value,
					'checked': self.mode === value ? 'checked' : null,
					'change': function() {
						self.mode = value;
						self.updateModePanels();
					}
				}),
				E('strong', {}, labelText)
			]);
		};

		var root = E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Subnet Source')),
			E('p', { 'class': 'cbi-map-descr' },
				_('Choose the IP CIDR list source (Cloudflare IP, CloudFront IP, or Manual Input) and select which ranges to scan.')),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('IP CIDR Source')),
				E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;' }, [
					makeRadio('cloudflare', _('Cloudflare IP') + ' (' + this.catalog.cloudflare.length + ' CIDRs)'),
					makeRadio('cloudfront', _('CloudFront IP') + ' (' + this.catalog.cloudfront.length + ' CIDRs)'),
					makeRadio('manual', _('Manual Input'))
				]),
				E('div', { 'id': 'cfscanner-checklist-panel', 'style': this.mode === 'manual' ? 'display:none;' : 'display:block;' }, [
					E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:8px;' }, [
						E('input', {
							'id': 'cfscanner-cidr-filter',
							'type': 'text',
							'class': 'cbi-input-text',
							'placeholder': _('Filter CIDR (e.g. 104.16 or 13.32)...'),
							'input': function() { self.renderChecklist(); }
						}),
						E('button', {
							'type': 'button',
							'class': 'cbi-button',
							'click': function() {
								var list = self.catalog[self.mode] || [];
								var filter = (document.getElementById('cfscanner-cidr-filter').value || '').trim().toLowerCase();
								list.forEach(function(cidr) {
									if (!filter || cidr.toLowerCase().indexOf(filter) !== -1)
										self.selected[self.mode][cidr] = true;
								});
								self.renderChecklist();
							}
						}, _('Select All')),
						E('button', {
							'type': 'button',
							'class': 'cbi-button',
							'click': function() {
								var list = self.catalog[self.mode] || [];
								var filter = (document.getElementById('cfscanner-cidr-filter').value || '').trim().toLowerCase();
								if (!filter)
									self.selected[self.mode] = {};
								else
									list.forEach(function(cidr) {
										if (cidr.toLowerCase().indexOf(filter) !== -1)
											delete self.selected[self.mode][cidr];
									});
								self.renderChecklist();
							}
						}, _('Clear All'))
					]),
					E('div', { 'id': 'cfscanner-cidr-summary', 'style': 'font-size:12px;color:#5f6770;margin-bottom:8px;' }, ''),
					E('div', {
						'id': 'cfscanner-cidr-grid',
						'style': 'display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:8px;max-height:22rem;overflow-y:auto;padding:8px;border:1px solid #d8dce0;border-radius:3px;background:#fafafa;'
					})
				]),
				E('div', { 'id': 'cfscanner-manual-panel', 'style': this.mode === 'manual' ? 'display:block;' : 'display:none;' }, [
					E('p', { 'style': 'margin:0 0 6px;' }, _('Enter IP addresses or CIDR ranges (one per line or comma-separated):')),
					E('textarea', {
						'id': 'cfscanner-manual-input',
						'class': 'cbi-input-textarea',
						'rows': 8,
						'style': 'width:100%;font-family:monospace;',
						'placeholder': '104.16.0.0/24\n172.64.0.0/24\n13.32.0.1'
					}, this.manualText)
				])
			])
		]);

		window.setTimeout(function() {
			self.updateModePanels();
		}, 0);

		return root;
	}
});
