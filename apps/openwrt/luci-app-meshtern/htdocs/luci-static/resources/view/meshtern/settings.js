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

function routerFirewall(section) {
	const mode = section.option(form.ListValue, 'manage_services', _('Router local access'),
		_('Allow all follows console permissions for this router. Custom limits services further. Off removes managed access rules. Subnet forwarding and WAN access are separate.'));
	mode.widget = 'radio';
	mode.default = '0';
	mode.rmempty = false;
	mode.value('policy', _('Allow all'));
	mode.value('1', _('Custom'));
	mode.value('0', _('Off'));

	const presets = [
		['service_http', _('HTTP (TCP 80)'), 'tcp:80'],
		['service_https', _('HTTPS (TCP 443)'), 'tcp:443'],
		['service_ping', _('IPv4 Ping'), 'ping']
	].map(function([name, label, value]) {
		const flag = section.option(form.Flag, name, label);
		flag.depends('manage_services', '1');
		flag.retain = true;
		flag.rmempty = false;
		return { flag, value };
	});
	const ports = section.option(form.Value, 'service_ports', _('Additional ports'),
		_('Separate ports with spaces. Select up to 64 services in total.'));
	ports.placeholder = 'tcp:8443 udp:53';
	ports.depends('manage_services', '1');
	ports.retain = true;
	ports.validate = function(id, value) {
		for (const service of value.split(/ +/).filter(Boolean)) {
			const port = /^(tcp|udp):([1-9][0-9]{0,4})$/.exec(service);
			if (!port || Number(port[2]) > 65535)
				return _('Enter a single TCP or UDP port from 1 to 65535, such as tcp:8443 or udp:53.');
		}
		return true;
	};
	ports.parse = function(id) {
		if (this.isActive(id)) {
			const selected = presets.filter(preset => preset.flag.formvalue(id) === '1').map(preset => preset.value);
			const services = selected.concat(this.formvalue(id).split(/ +/).filter(Boolean));
			if (!services.length || services.length > 64 || new Set(services).size !== services.length)
				return Promise.reject(new TypeError(_('Select 1 to 64 services without duplicates.')));
		}
		return form.Value.prototype.parse.call(this, id);
	};
}

return view.extend({
	render: function() {
		const map = new form.Map('meshtern', [
			E('img', { src: L.resource('view/meshtern/tern.svg'), width: 32, height: 32, alt: '' }),
			' ', _('MeshTern')
		]);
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
		const wan = section.option(form.Flag, 'allow_p2p_wan', _('Allow direct connections from WAN'),
			_('Allow incoming UDP traffic only on the MeshTern tunnel listener.'));
		wan.default = '0';
		wan.rmempty = false;
		const mapping = section.option(form.Flag, 'port_mapping', _('Automatic port mapping'),
			_('Ask the upstream gateway to map the tunnel UDP port during automatic discovery. The local firewall stays unchanged.'));
		mapping.default = '0';
		mapping.rmempty = false;
		const router = section.option(form.Flag, 'subnet_router', _('LAN subnet router'));
		router.rmempty = false;
		const zone = section.option(form.Value, 'lan_zone', _('LAN firewall zone'));
		zone.depends('subnet_router', '1');
		zone.retain = true;
		zone.rmempty = false;
		zone.validate = function(section, value) {
			return (/^\w+$/.test(value) && !/^wan6?$/.test(value)) || _('Choose a LAN zone');
		};
		routerFirewall(section);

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
