package com.meshtern.android

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.json.JSONObject

@Composable
private fun Panel(content: @Composable ColumnScope.() -> Unit) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
        shape = corners
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp), content = content)
    }
}

@Composable
private fun Detail(label: Int, value: String) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(stringResource(label), Modifier.weight(1f), color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun ExitPicker(status: Status, model: MeshViewModel) {
    var expanded by remember { mutableStateOf(false) }
    val exits = status.exits
    val local = stringResource(R.string.local_exit)
    val current = exits.find { it.id == status.selectedExit } ?: exits.find { it.active }
    Panel {
        Text(stringResource(R.string.exit_label), fontWeight = FontWeight.SemiBold)
        if (status.canSelectExit) {
            Box {
                OutlinedButton(
                    onClick = { expanded = true }, shape = corners, modifier = Modifier.fillMaxWidth(),
                    enabled = status.online && !model.busy
                ) {
                    Text(current?.name ?: local)
                }
                DropdownMenu(
                    expanded = expanded,
                    onDismissRequest = { expanded = false },
                    containerColor = MaterialTheme.colorScheme.surface,
                    shape = corners
                ) {
                    DropdownMenuItem(text = { Text(local) }, onClick = {
                        expanded = false
                        model.selectExit(null)
                    })
                    exits.forEach { exit ->
                        DropdownMenuItem(text = { Text(exit.name) }, onClick = {
                            expanded = false
                            model.selectExit(exit.id)
                        })
                    }
                }
            }
        }
        if (status.exitControl == "locked") {
            current?.let { Text(it.name) }
            Text(stringResource(R.string.managed), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        when {
            status.exitBlocked -> Text(stringResource(R.string.blocked), color = MaterialTheme.colorScheme.error)
            status.exitStatus == "fallback" -> Text(stringResource(R.string.fallback))
        }
    }
}

@Composable
private fun Copy(label: Int, value: String) {
    val context = LocalContext.current
    val title = stringResource(label)
    TextButton(onClick = {
        context.getSystemService(ClipboardManager::class.java).setPrimaryClip(ClipData.newPlainText(title, value))
    }) { Text(title) }
}

@Composable
private fun Reasons(online: Boolean, error: String?, denied: Long) {
    val reason = when {
        error == "device_revoked" -> R.string.revoked
        error == "network_installation_failed" -> R.string.vpn_config
        !online || error == "control_unavailable" -> R.string.control_unreachable
        else -> null
    }
    reason?.let { Text(stringResource(it), color = MaterialTheme.colorScheme.error) }
    if (denied > 0) Text(pluralStringResource(R.plurals.policy_denied, denied.coerceAtMost(Int.MAX_VALUE.toLong()).toInt(), denied))
}

@Composable
private fun pathLabel(service: Service): String {
    val path = when (service.path) {
        "direct" -> stringResource(when (service.directKind) {
            "lan" -> R.string.lan_direct
            "public" -> R.string.public_direct
            else -> R.string.direct
        })
        "relay" -> service.relayName?.let { stringResource(R.string.via_edge, it) }
            ?: stringResource(R.string.relay)
        else -> stringResource(R.string.unavailable)
    }
    return listOfNotNull(path, service.transport?.uppercase()).joinToString(" · ")
}

@Composable
private fun Target(target: Destination) {
    val service = target.primary
    var expanded by remember { mutableStateOf(false) }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(service.name, fontWeight = FontWeight.Medium)
        Text(service.address, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(pathLabel(service), Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
            service.latency?.let {
                Text(stringResource(R.string.latency, it), fontFamily = FontFamily.Monospace,
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
        if (target.ports.isNotEmpty()) {
            Row(Modifier.fillMaxWidth()) {
                val showAll = expanded && target.ports.size > 1
                if (!showAll) {
                    Text(target.summary, Modifier.weight(1f).align(Alignment.CenterVertically),
                        fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
                        maxLines = 2, overflow = TextOverflow.Ellipsis)
                }
                if (showAll) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        target.grants.forEach { grant ->
                            Text(grant.ports.joinToString("\n") { it.label }, fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.bodySmall)
                            if (pathLabel(grant) != pathLabel(service)) {
                                Text(pathLabel(grant), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                if (target.ports.size > 1) {
                    TextButton(onClick = { expanded = !expanded }) {
                        Text(stringResource(if (expanded) R.string.hide_services else R.string.all_services))
                    }
                }
            }
        }
        Copy(R.string.copy_ip, service.address.removeSuffix("/32").removeSuffix("/128"))
        target.names.forEach { name ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(name, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                Copy(R.string.copy_domain, name)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun Diagnostics(data: JSONObject, empty: Boolean, onDismiss: () -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = MaterialTheme.colorScheme.surface) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 24.dp).padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(stringResource(R.string.diagnostics), style = MaterialTheme.typography.titleLarge)
            Reasons(data.getBoolean("control_online"), data.optString("error").takeUnless { data.isNull("error") }, data.getLong("denied"))
            if (empty && data.getBoolean("control_online")) Text(stringResource(R.string.no_targets))
            Copy(R.string.copy_diagnostics, JSONObject(data, arrayOf(
                "error", "control_online", "connected", "links", "session_count", "delivered", "denied",
                "retired", "queue_drops", "dns_available", "transports"
            )).toString(2))
            Detail(R.string.links, data.getString("links"))
            Detail(R.string.sessions, data.getString("session_count"))
            Detail(R.string.delivered, data.getString("delivered"))
            Detail(R.string.denied, data.getString("denied"))
            Detail(R.string.queue_drops, data.getString("queue_drops"))
            Detail(R.string.dns, stringResource(if (data.getBoolean("dns_available")) R.string.available else R.string.unavailable))
            if (!data.isNull("error")) Detail(R.string.last_error, data.getString("error"))
        }
    }
}

@Composable
fun Home(status: Status, model: MeshViewModel, toggle: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text(status.network, Modifier.weight(1f), style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold)
            if (status.canSwitchNetwork) {
                var expanded by remember(status.networkId) { mutableStateOf(false) }
                val enabled = !model.busy && (!status.running || status.online)
                Box {
                    TextButton(onClick = { expanded = true }, enabled = enabled) {
                        Text(stringResource(R.string.switch_network))
                    }
                    DropdownMenu(expanded = expanded && enabled, onDismissRequest = { expanded = false },
                        containerColor = colors.surface, shape = corners) {
                        status.availableNetworks.forEach { network ->
                            DropdownMenuItem(text = { Text(network.name) }, enabled = network.id != status.networkId,
                                onClick = {
                                    expanded = false
                                    model.switchNetwork(network.id)
                                })
                        }
                    }
                }
            }
        }
        Text(status.organization + " · " + status.login, color = colors.onSurfaceVariant)
    }
    Panel {
        val connection = when {
            status.connected -> R.string.connected
            status.running -> R.string.connecting
            else -> R.string.disconnected
        }
        Text(stringResource(connection), style = MaterialTheme.typography.titleLarge)
        Detail(R.string.virtual_ip, status.address)
        if (status.address.isNotBlank()) Copy(R.string.copy_ip, status.address)
        if (status.running) Reasons(status.online, status.lastError, status.denied)
        Row(
            Modifier.background(colors.surfaceVariant, corners).padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(Modifier.size(7.dp).background(if (status.online) Color(0xFF10B981) else colors.outline, CircleShape))
            Text(stringResource(if (status.online) R.string.control_online else R.string.control_offline),
                style = MaterialTheme.typography.labelMedium)
        }
        PrimaryButton(stringResource(if (status.running) R.string.disconnect else R.string.connect),
            !model.busy && !status.locked, toggle)
        if (status.locked) Text(stringResource(R.string.managed), color = colors.onSurfaceVariant)
    }
    if (status.running && (status.exitControl == "locked" || status.canSelectExit || status.exitBlocked)) {
        ExitPicker(status, model)
    }
    if (status.running) {
        Panel {
            var search by remember(status.networkId, status.login) { mutableStateOf("") }
            val groups = status.matchingTargets(search)
            if (status.targetGroups.isEmpty()) {
                Text(stringResource(if (status.online) R.string.no_targets else R.string.wait_control),
                    color = colors.onSurfaceVariant)
                TextButton(onClick = model::refresh, enabled = !model.busy) {
                    Text(stringResource(R.string.refresh))
                }
            }
            if (status.targetGroups.isNotEmpty()) {
                OutlinedTextField(value = search, onValueChange = { search = it },
                    label = { Text(stringResource(R.string.search_targets)) },
                    singleLine = true, modifier = Modifier.fillMaxWidth(), shape = corners)
                if (groups.isEmpty()) Text(stringResource(R.string.no_matches), color = colors.onSurfaceVariant)
            }
            groups.forEach { (group, targets) ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(stringResource(group.title), Modifier.weight(1f), fontWeight = FontWeight.SemiBold)
                    if (group == groups.keys.first()) {
                        TextButton(onClick = model::refresh, enabled = !model.busy) {
                            Text(stringResource(R.string.refresh_latency))
                        }
                    }
                }
                targets.forEachIndexed { index, target ->
                    if (index > 0) HorizontalDivider()
                    key(status.networkId, group, target.primary.identity) { Target(target) }
                }
            }
        }
        OutlinedButton(onClick = model::diagnose, shape = corners, modifier = Modifier.fillMaxWidth(), enabled = !model.busy) {
            Text(stringResource(R.string.diagnostics))
        }
    }
    model.diagnostics?.let { Diagnostics(it, status.targetGroups.isEmpty()) { model.diagnostics = null } }
}
