package com.meshtern.android

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowDropDown
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.onClick
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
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
        Text(value, Modifier.weight(1f), fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.bodyMedium, textAlign = TextAlign.End)
    }
}

@Composable
private fun rememberPickerExpanded(status: Status, enabled: Boolean) =
    remember(status.organization, status.login, status.networkId, status.running, enabled) { mutableStateOf(false) }

@Composable
private fun NetworkPicker(status: Status, model: MeshViewModel) {
    val colors = MaterialTheme.colorScheme
    val enabled = status.canOpenNetworks && !model.busy
    var expanded by rememberPickerExpanded(status, enabled)
    val label = stringResource(R.string.switch_network)
    Box {
        OutlinedButton(
            onClick = { expanded = true },
            enabled = enabled,
            shape = corners,
            colors = ButtonDefaults.outlinedButtonColors(disabledContentColor = colors.onSurfaceVariant),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).semantics { onClick(label = label, action = null) }
        ) {
            Text(status.network.ifBlank { stringResource(R.string.unavailable) }, Modifier.weight(1f),
                style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Icon(Icons.Default.ArrowDropDown, contentDescription = null)
        }
        DropdownMenu(expanded = expanded && enabled, onDismissRequest = { expanded = false },
            containerColor = colors.surface, shape = corners) {
            status.availableNetworks.forEach { network ->
                key(network.id) {
                    val current = network.id == status.networkId
                    DropdownMenuItem(
                        text = { Text(network.name) },
                        enabled = enabled && status.canSwitchNetwork && !current,
                        colors = MenuDefaults.itemColors(disabledTextColor = colors.onSurfaceVariant),
                        modifier = Modifier.heightIn(min = 48.dp).semantics { selected = current },
                        onClick = {
                            expanded = false
                            model.switchNetwork(network.id, status)
                        }
                    )
                }
            }
            status.networkMenuHint?.let {
                Text(stringResource(it), Modifier.widthIn(max = 280.dp).padding(horizontal = 16.dp, vertical = 12.dp),
                    color = colors.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
            }
        }
    }
    if (status.running && !status.online && !status.locked && status.connectionHint == null) {
        Text(stringResource(R.string.switch_when_online), color = colors.onSurfaceVariant)
    }
}

@Composable
private fun ExitPicker(status: Status, model: MeshViewModel) {
    val enabled = status.canSelectExit && status.online && !model.busy
    var expanded by rememberPickerExpanded(status, enabled)
    val exits = status.exits
    val local = stringResource(R.string.local_exit)
    val current = exits.find { it.id == status.selectedExit } ?: exits.find { it.active }
    Panel {
        Text(stringResource(R.string.exit_label), fontWeight = FontWeight.SemiBold)
        if (status.canSelectExit) {
            Box {
                OutlinedButton(
                    onClick = { expanded = true }, shape = corners, modifier = Modifier.fillMaxWidth(),
                    enabled = enabled
                ) {
                    Text(current?.name ?: local)
                }
                DropdownMenu(
                    expanded = expanded && enabled,
                    onDismissRequest = { expanded = false },
                    containerColor = MaterialTheme.colorScheme.surface,
                    shape = corners
                ) {
                    DropdownMenuItem(text = { Text(local) }, enabled = enabled, onClick = {
                        expanded = false
                        model.selectExit(null)
                    })
                    exits.forEach { exit ->
                        key(exit.id) {
                            DropdownMenuItem(text = { Text(exit.name) }, enabled = enabled, onClick = {
                                expanded = false
                                model.selectExit(exit.id)
                            })
                        }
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
    val latency = service.latency?.let { stringResource(R.string.latency, it) }
    return listOfNotNull(path, service.transport?.uppercase(), latency).joinToString(" · ")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun DetailSheet(title: String, onDismiss: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = MaterialTheme.colorScheme.surface) {
        Column(Modifier.verticalScroll(rememberScrollState()).padding(horizontal = 24.dp).padding(bottom = 32.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(title, Modifier.weight(1f).semantics { heading() }, style = MaterialTheme.typography.titleLarge)
                TextButton(onClick = onDismiss) { Text(stringResource(R.string.close)) }
            }
            content()
        }
    }
}

@Composable
private fun Target(target: Destination, model: MeshViewModel) {
    val service = target.primary
    val address = service.address.removeSuffix("/32").removeSuffix("/128")
    var open by remember { mutableStateOf(false) }
    Row(Modifier.fillMaxWidth().heightIn(min = 56.dp)
        .clickable(role = Role.Button) { open = true }.padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(service.name, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(address, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(stringResource(R.string.details), style = MaterialTheme.typography.labelLarge)
    }
    if (!open) return
    DetailSheet(service.name, onDismiss = { open = false }) {
        var expanded by remember { mutableStateOf(false) }
        Text(service.address, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant)
        val path = pathLabel(service)
        Text(path, style = MaterialTheme.typography.bodyMedium)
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
                            val grantPath = pathLabel(grant)
                            if (grantPath != path) Text(grantPath, style = MaterialTheme.typography.bodySmall)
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
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Copy(R.string.copy_ip, address)
            TextButton(onClick = model::refresh, enabled = !model.busy) {
                Text(stringResource(R.string.refresh_latency))
            }
        }
        target.names.forEach { name ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Text(name, Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
                Copy(R.string.copy_domain, name)
            }
        }
    }
}

@Composable
private fun Diagnostics(data: JSONObject, empty: Boolean, onDismiss: () -> Unit) {
    DetailSheet(stringResource(R.string.diagnostics), onDismiss) {
        val online = data.getBoolean("control_online")
        Text(stringResource(when (online) {
            true -> R.string.control_online
            false -> R.string.control_offline
        }))
        if (empty && online) Text(stringResource(R.string.no_targets))
        Copy(R.string.copy_diagnostics, JSONObject(data, arrayOf(
            "error", "control_online", "connected", "links", "session_count", "delivered", "denied",
            "retired", "queue_drops", "dns_available", "transports"
        )).toString(2))
        Detail(R.string.links, data.getString("links"))
        Detail(R.string.sessions, data.getString("session_count"))
        Detail(R.string.delivered, data.getString("delivered"))
        Detail(R.string.denied, data.getString("denied"))
        Detail(R.string.queue_drops, data.getString("queue_drops"))
        Detail(R.string.dns, stringResource(when (data.getBoolean("dns_available")) {
            true -> R.string.available
            false -> R.string.unavailable
        }))
        if (!data.isNull("error")) Detail(R.string.last_error, data.getString("error"))
    }
}

@Composable
fun Home(status: Status, model: MeshViewModel, toggle: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Panel {
        Text(stringResource(status.connectionLabel), style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.SemiBold, modifier = Modifier.semantics {
                heading()
                liveRegion = LiveRegionMode.Polite
            })
        NetworkPicker(status, model)
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(stringResource(R.string.virtual_ip), style = MaterialTheme.typography.bodySmall,
                    color = colors.onSurfaceVariant)
                Text(status.address.ifBlank { "—" }, fontFamily = FontFamily.Monospace)
            }
            if (status.address.isNotBlank()) Copy(R.string.copy_address, status.address)
        }
        status.connectionHint?.let { Text(stringResource(it), color = colors.error) }
        PrimaryButton(stringResource(if (status.running) R.string.disconnect else R.string.connect),
            !model.busy && !status.locked, toggle)
        if (status.locked) Text(stringResource(R.string.managed), color = colors.onSurfaceVariant)
    }
    if (status.running && (status.exitControl == "locked" || status.canSelectExit || status.exitBlocked)) {
        ExitPicker(status, model)
    }
    if (status.running && (status.targetGroups.isNotEmpty() || status.online && status.lastError == null)) {
        Panel {
            var search by remember(status.networkId, status.login) { mutableStateOf("") }
            val groups = status.matchingTargets(search)
            if (status.targetGroups.isEmpty()) {
                Text(stringResource(R.string.no_targets), color = colors.onSurfaceVariant)
            }
            if (status.targetGroups.isNotEmpty()) {
                OutlinedTextField(value = search, onValueChange = { search = it },
                    label = { Text(stringResource(R.string.search_targets)) },
                    singleLine = true, modifier = Modifier.fillMaxWidth(), shape = corners)
                if (groups.isEmpty()) Text(stringResource(R.string.no_matches), color = colors.onSurfaceVariant)
            }
            groups.forEach { (group, targets) ->
                Text(stringResource(group.title), Modifier.semantics { heading() }, fontWeight = FontWeight.SemiBold)
                targets.forEachIndexed { index, target ->
                    if (index > 0) HorizontalDivider()
                    key(status.networkId, status.login, group, target.primary.identity) { Target(target, model) }
                }
            }
        }
    }
    if (status.running) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (status.targetGroups.isEmpty()) {
                TextButton(onClick = model::refresh, enabled = !model.busy) {
                    Text(stringResource(R.string.refresh))
                }
            }
            OutlinedButton(onClick = model::diagnose, shape = corners, modifier = Modifier.weight(1f), enabled = !model.busy) {
                Text(stringResource(R.string.diagnostics))
            }
        }
    }
    model.diagnostics?.let { Diagnostics(it, status.targetGroups.isEmpty()) { model.diagnostics = null } }
}
