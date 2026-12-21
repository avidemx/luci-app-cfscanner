'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';

var callUciCommit = rpc.declare({
	object: 'uci',
	method: 'commit',
	params: [ 'config' ]
});

return view.extend({
	handleSaveApply: null,

	handleSave: function() {
		var map = this.map;
		if (!map)
			return Promise.resolve();

		return map.save().then(function() {
			return callUciCommit('cfscanner');
		}).then(function() {
			uci.unload('cfscanner');
			return uci.load('cfscanner');
		}).then(function() {
			if (ui && ui.changes && typeof ui.changes.update === 'function')
				ui.changes.update();
			var noticeNode = ui.addNotification(null, E('p', {}, _('Speed Test settings saved. Start a scan from the Dashboard tab.')), 'info');
			if (noticeNode) {
				window.setTimeout(function() {
					if (noticeNode.parentNode)
						noticeNode.parentNode.removeChild(noticeNode);
				}, 2500);
			}
		}).catch(function(err) {
			ui.addNotification(null, E('p', {}, _('Unable to save Speed Test settings: ') + (err && err.message ? err.message : String(err))), 'error');
		});
	},

	render: function() {
		var m, s, o;

		m = new form.Map('cfscanner', _('Speed Test'),
			_('Configure scan parallelism, fronting test options, and download/upload speed test thresholds. Timeouts include both the allowed response latency and the configured transfer duration.'));
		this.map = m;

		s = m.section(form.NamedSection, 'main', 'cfscanner', _('Scan & Speed Settings'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Value, 'threads', _('Parallel threads'));
		o.datatype = 'range(1,64)';
		o.default = '4';

		o = s.option(form.Value, 'tries', _('Attempts per IP'));
		o.datatype = 'range(1,10)';
		o.default = '1';

		o = s.option(form.Flag, 'shuffle', _('Shuffle IP list'));
		o.default = '1';
		o.description = _('Randomize IP scan order across selected subnets so active ranges are tested sooner.');

		o = s.option(form.Flag, 'serial_speedtest', _('Per-IP bandwidth test (1 IP at a time)'));
		o.default = '1';
		o.description = _('Keep port-443 checks parallel across threads, but test download/upload bandwidth one IP at a time so each IP uses full available bandwidth.');

		o = s.option(form.Flag, 'fronting', _('Enable fronting test'));
		o.default = '0';

		o = s.option(form.Value, 'fronting_timeout', _('Fronting timeout (seconds)'));
		o.datatype = 'ufloat';
		o.default = '1';
		o.depends('fronting', '1');

		o = s.option(form.Value, 'download_speed', _('Minimum download speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';

		o = s.option(form.Value, 'download_size', _('Download size per IP (KB)'));
		o.datatype = 'ufloat';
		o.default = '0';
		o.placeholder = '0';
		o.description = _('Payload size downloaded per IP in KB (for example 1000 = 1 MB). Set to 0 to match Minimum download speed.');

		o = s.option(form.Value, 'download_time', _('Download test duration (seconds)'));
		o.datatype = 'ufloat';
		o.default = '2';

		o = s.option(form.Value, 'download_latency', _('Maximum download latency (seconds)'));
		o.datatype = 'ufloat';
		o.default = '3';

		o = s.option(form.Flag, 'upload', _('Enable upload test'));
		o.default = '0';

		o = s.option(form.Value, 'upload_speed', _('Minimum upload speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';
		o.depends('upload', '1');

		o = s.option(form.Value, 'upload_time', _('Upload test duration (seconds)'));
		o.datatype = 'ufloat';
		o.default = '2';
		o.depends('upload', '1');

		o = s.option(form.Value, 'upload_latency', _('Maximum upload latency (seconds)'));
		o.datatype = 'ufloat';
		o.default = '3';
		o.depends('upload', '1');

		return m.render();
	}
});
