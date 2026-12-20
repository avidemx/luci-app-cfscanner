'use strict';
'require view';
'require form';

return view.extend({
	render: function() {
		var m, s, o;

		m = new form.Map('cfscanner', _('Speed Test'),
			_('Configure scan parallelism, fronting test options, and download/upload speed test thresholds. Timeouts include both the allowed response latency and the configured transfer duration.'));

		s = m.section(form.NamedSection, 'main', 'cfscanner', _('Scan & Speed Settings'));
		s.anonymous = true;
		s.addremove = false;

		o = s.option(form.Value, 'threads', _('Parallel threads'));
		o.datatype = 'range(1,64)';
		o.default = '4';

		o = s.option(form.Value, 'tries', _('Attempts per IP'));
		o.datatype = 'range(1,10)';
		o.default = '1';

		o = s.option(form.Flag, 'fronting', _('Enable fronting test'));
		o.default = '0';

		o = s.option(form.Value, 'fronting_timeout', _('Fronting timeout (seconds)'));
		o.datatype = 'ufloat';
		o.default = '1';
		o.depends('fronting', '1');

		o = s.option(form.Value, 'download_speed', _('Minimum download speed (KB/s)'));
		o.datatype = 'ufloat';
		o.default = '50';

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
