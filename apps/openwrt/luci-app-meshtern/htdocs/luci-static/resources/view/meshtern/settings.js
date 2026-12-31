'use strict';
'require view';
'require form';
'require rpc';
'require ui';

const uploadCA = rpc.declare({ object: 'meshtern', method: 'upload_ca', params: ['pem'] });
const enroll = rpc.declare({ object: 'meshtern', method: 'enroll', params: ['key'] });

function notify(message, type) {
	ui.addNotification(null, E('p', {}, document.createTextNode(message)), type);
}

function validateUrl(section, value) {
	try {
		const url = new URL(value);
		if (url.protocol === 'https:' && !url.username && !url.password &&
			url.pathname === '/' && !url.search && !url.hash) return true;
	} catch (error) {
		return _('Enter an HTTPS origin with an optional port');
	}
	return _('Enter an HTTPS origin with an optional port');
}

return view.extend({
	render: function() {
		const map = new form.Map('meshtern', _('MeshTern'));
		const section = map.section(form.NamedSection, 'main', 'meshtern');
		const enabled = section.option(form.Flag, 'enabled', _('Enable MeshTern'));
		enabled.rmempty = false;
		const server = section.option(form.Value, 'server_url', _('Server URL'));
		server.placeholder = 'https://vpn.example.org';
		server.validate = validateUrl;
		server.rmempty = false;
		const grpc = section.option(form.Value, 'grpc_url', _('gRPC URL'),
			_('Leave empty to discover automatically from the server.'));
		grpc.placeholder = _('Automatic');
		grpc.validate = (section, value) => !value || validateUrl(section, value);
		grpc.rmempty = true;
		const ca = section.option(form.Value, 'ca_file', _('CA PEM path'),
			_('Leave empty for public HTTPS; upload a custom CA for self-signed servers.'));
		ca.placeholder = _('Automatic');
		ca.rmempty = true;
		ca.validate = function(section, path) {
			if (!path) return true;
			return (/^\/etc\/(meshtern|ssl\/certs)\/[\w.\/-]+\.pem$/.test(path) && !path.includes('..')) ||
				_('Choose a PEM file under /etc/meshtern or /etc/ssl/certs');
		};
		const upload = section.option(form.DummyValue, '_ca', _('Import CA'));
		upload.renderWidget = function(sectionId) {
			const input = E('input', { 'type': 'file', 'accept': '.pem,.crt', 'disabled': map.readonly || null });
			input.addEventListener('change', async function() {
				const file = input.files[0];
				if (!file) return;
				input.disabled = true;
				try {
					if (file.size > 16384) throw new Error(_('Choose a PEM certificate up to 16 KiB'));
					const result = await uploadCA(await file.text());
					if (!result.path) throw new Error(_('The router rejected the certificate'));
					ca.getUIElement(sectionId).setValue(result.path);
					notify(_('Certificate imported. Save and apply before enrollment.'), 'info');
				} catch (error) {
					notify(error.message, 'error');
				} finally {
					input.value = '';
					input.disabled = false;
				}
			});
			return input;
		};
		const tun = section.option(form.Value, 'tun', _('TUN interface'));
		tun.rmempty = false;
		tun.validate = function(section, value) {
			return /^[A-Za-z0-9][A-Za-z0-9-]{0,14}$/.test(value) || _('Use up to 15 letters, numbers or hyphens');
		};
		const listen = section.option(form.Value, 'listen', _('Listen address'));
		listen.datatype = 'ipaddrport(1)';
		listen.rmempty = false;
		const advertise = section.option(form.Value, 'advertise', _('Advertised endpoint'));
		advertise.placeholder = _('Automatic');
		advertise.datatype = 'or(hostport,ipaddrport(1))';
		const router = section.option(form.Flag, 'subnet_router', _('LAN subnet router'));
		router.rmempty = false;
		const zone = section.option(form.Value, 'lan_zone', _('LAN firewall zone'));
		zone.depends('subnet_router', '1');
		zone.retain = true;
		zone.rmempty = false;
		zone.validate = function(section, value) {
			return (/^\w+$/.test(value) && !/^wan6?$/.test(value)) || _('Choose a LAN zone');
		};
		const manage = section.option(form.Flag, 'manage_services', _('Allow MeshTern to manage services on this router'),
			_('Selected services also require a matching MeshTern access rule.'));
		manage.rmempty = false;
		for (const [name, label] of [
			['service_http', _('HTTP (TCP 80)')],
			['service_https', _('HTTPS (TCP 443)')],
			['service_ping', _('IPv4 Ping')]
		]) {
			const service = section.option(form.Flag, name, label);
			service.depends('manage_services', '1');
			service.retain = true;
			service.rmempty = false;
		}

		const key = section.option(form.DummyValue, '_key', _('Enrollment key'),
			_('Save and apply the connection settings first. The key is used once and is never saved in UCI.'));
		key.renderWidget = function() {
			const input = E('input', { 'type': 'password', 'autocomplete': 'new-password',
				'maxlength': 43, 'disabled': map.readonly || null, 'aria-label': _('Enrollment key') });
			const button = E('button', { 'class': 'btn cbi-button-action', 'type': 'button',
				'disabled': map.readonly || null, 'click': ui.createHandlerFn(this, async function() {
					const value = input.value;
					input.value = '';
					if (!/^[\w-]{43}$/.test(value)) return notify(_('Invalid enrollment key'), 'error');
					try {
						const result = await enroll(value);
						if (result.status === 'active') return notify(_('Device enrolled'), 'info');
						if (result.status === 'pending') return notify(_('Awaiting approval. Retry with the same key after approval.'), 'info');
						notify(_('Enrollment failed. Check the saved settings and key.'), 'error');
					} catch (error) {
						notify(_('Enrollment failed. Check the saved settings and key.'), 'error');
					}
				})
			}, _('Enroll'));
			return E('div', {}, [input, ' ', button]);
		};
		return map.render();
	}
});
