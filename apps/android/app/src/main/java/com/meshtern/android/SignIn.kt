package com.meshtern.android

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

@Composable
private fun Field(
    label: Int,
    value: String,
    keyboard: KeyboardType,
    onChange: (String) -> Unit
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(stringResource(label)) },
        singleLine = true,
        modifier = Modifier.fillMaxWidth(),
        shape = corners,
        keyboardOptions = KeyboardOptions(keyboardType = keyboard, autoCorrectEnabled = false),
        visualTransformation = when (keyboard) {
            KeyboardType.Password -> PasswordVisualTransformation()
            else -> VisualTransformation.None
        }
    )
}

@Composable
fun PrimaryButton(label: String, enabled: Boolean, onClick: () -> Unit) {
    Button(onClick = onClick, enabled = enabled, shape = corners, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
        Text(label)
    }
}

@Composable
fun SignIn(status: Status, model: MeshViewModel, error: String?) {
    val ready = !model.busy
    val title = when (status.state) {
        "password" -> R.string.sign_in
        "sso" -> R.string.sso_complete
        "mfa_required" -> R.string.verification
        "choose" -> R.string.choose_network
        else -> R.string.server_title
    }
    Spacer(Modifier.height(12.dp))
    if (status.organization.isNotBlank()) {
        Text(status.organization, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
    Text(stringResource(title), style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
    when (status.state) {
        "signed_out" -> {
            val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
                uri?.let(model::importCa)
            }
            Field(R.string.server_url, model.server, KeyboardType.Uri) { model.server = it }
            var advanced by remember { mutableStateOf(false) }
            TextButton(onClick = { advanced = !advanced }, enabled = ready) {
                Text(stringResource(if (advanced) R.string.hide_advanced else R.string.advanced))
            }
            if (advanced) {
                Field(R.string.grpc_url, model.grpc, KeyboardType.Uri) { model.grpc = it }
                OutlinedButton(
                    onClick = { picker.launch(arrayOf("*/*")) },
                    enabled = ready,
                    shape = corners,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                ) {
                    Text(stringResource(if (model.ca.isBlank()) R.string.import_ca else R.string.replace_ca))
                }
                if (model.ca.isNotBlank()) {
                    TextButton(onClick = model::clearCa, enabled = ready) { Text(stringResource(R.string.clear_ca)) }
                }
            }
            PrimaryButton(stringResource(R.string.continue_label), ready && model.server.isNotBlank(), model::bootstrap)
        }
        "password" -> {
            Text(status.server, color = MaterialTheme.colorScheme.onSurfaceVariant)
            var password by remember { mutableStateOf("") }
            var answer by remember(model.captcha) { mutableStateOf("") }
            Field(R.string.login, model.username, KeyboardType.Text) { model.username = it }
            Field(R.string.password, password, KeyboardType.Password) { password = it }
            if (status.captchaRequired) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    model.captcha?.let {
                        Image(it.asImageBitmap(), stringResource(R.string.captcha), Modifier.size(180.dp, 56.dp))
                    }
                    TextButton(onClick = model::loadCaptcha, enabled = ready) { Text(stringResource(R.string.refresh)) }
                }
                Field(R.string.answer, answer, KeyboardType.Number) { answer = it }
            }
            PrimaryButton(stringResource(R.string.sign_in),
                ready && model.username.isNotBlank() && password.isNotEmpty() &&
                    (!status.captchaRequired || (model.captcha != null && answer.isNotBlank()))) {
                model.login(password, answer)
                password = ""
            }
            if (status.canStartSso(error)) {
                OutlinedButton(
                    onClick = model::startSso,
                    enabled = ready,
                    shape = corners,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                ) {
                    Text(stringResource(R.string.sso_sign_in))
                }
            }
        }
        "sso" -> {
            val form = model.sso
            Field(R.string.sso_code, form.code, KeyboardType.Password) { form.code = it }
            Field(R.string.sso_totp, form.mfa, KeyboardType.Number) {
                form.mfa = it.filter { digit -> digit in '0'..'9' }.take(6)
            }
            PrimaryButton(stringResource(R.string.sign_in), ready && form.canSubmit, model::finishSso)
            TextButton(onClick = model::cancelSso, enabled = ready, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.cancel))
            }
        }
        "mfa_required" -> {
            var code by remember { mutableStateOf("") }
            Field(R.string.totp, code, KeyboardType.Number) { code = it.filter(Char::isDigit).take(6) }
            PrimaryButton(stringResource(R.string.verify), ready && code.length == 6) {
                model.loginMfa(code)
                code = ""
            }
        }
        "choose" -> {
            if (status.pending != null) Text(stringResource(R.string.pending))
            if (status.networks.isEmpty()) Text(stringResource(R.string.no_networks))
            status.networks.forEach { network ->
                val label = when (network.id) {
                    status.pending -> stringResource(R.string.retry) + " · " + network.name
                    else -> network.name
                }
                PrimaryButton(label, ready) { model.enroll(network.id) }
            }
        }
    }
}
