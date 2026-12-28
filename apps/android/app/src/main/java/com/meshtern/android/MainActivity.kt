package com.meshtern.android

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.net.toUri
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel

private val light = lightColorScheme(
    background = Color(0xFFFAFAFA), onBackground = Color(0xFF09090B),
    surface = Color.White, onSurface = Color(0xFF09090B),
    surfaceVariant = Color(0xFFF4F4F5), onSurfaceVariant = Color(0xFF52525B),
    primary = Color(0xFF18181B), onPrimary = Color(0xFFFAFAFA),
    outline = Color(0xFFA1A1AA), outlineVariant = Color(0xFFE4E4E7),
    error = Color(0xFFDC2626)
)

private val dark = darkColorScheme(
    background = Color(0xFF09090B), onBackground = Color(0xFFFAFAFA),
    surface = Color(0xFF111114), onSurface = Color(0xFFFAFAFA),
    surfaceVariant = Color(0xFF18181B), onSurfaceVariant = Color(0xFFA1A1AA),
    primary = Color(0xFFFAFAFA), onPrimary = Color(0xFF18181B),
    outline = Color(0xFF52525B), outlineVariant = Color(0xFF27272A),
    error = Color(0xFFEF4444)
)

val corners = RoundedCornerShape(8.dp)

private fun message(code: String) = when (code) {
    "INVALID_URL" -> R.string.invalid_url
    "INVALID_CA" -> R.string.invalid_ca
    "CA_REQUIRED" -> R.string.ca_required
    "ORG_UNAVAILABLE" -> R.string.org_unavailable
    "SIGN_IN_FAILED" -> R.string.login_failed
    "CAPTCHA_REQUIRED" -> R.string.captcha_required
    "SSO_REQUIRED" -> R.string.sso_required
    "MFA_REQUIRED" -> R.string.sso_mfa_required
    "BROWSER_UNAVAILABLE" -> R.string.browser_unavailable
    "RATE_LIMITED" -> R.string.limited
    "MANAGED_EXIT", "ACTION_DENIED" -> R.string.not_authorized
    "APPROVAL_REQUIRED" -> R.string.approval_required
    "VPN_PERMISSION" -> R.string.vpn_permission
    "VPN_CONFIG" -> R.string.vpn_config
    "ENGINE_STOPPED" -> R.string.engine_stopped
    else -> R.string.request_failed
}

class MainActivity : ComponentActivity() {
    private val vpnIntent by lazy { Intent(this, MeshTernVpnService::class.java) }

    private var pendingLink by mutableStateOf<String?>(null)

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        if (intent.action == Intent.ACTION_VIEW) pendingLink = intent.dataString
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState == null && intent.action == Intent.ACTION_VIEW) pendingLink = intent.dataString
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) dark else light) {
                MeshTern()
            }
        }
    }

    private fun startVpn() {
        startForegroundService(vpnIntent)
    }

    private fun disconnectVpn() {
        startService(Intent(this, MeshTernVpnService::class.java).setAction(MeshTernVpnService.ACTION_DISCONNECT))
    }

    @Composable
    private fun MeshTern(model: MeshViewModel = viewModel()) {
        val status by NativeBridge.status.collectAsStateWithLifecycle()
        val error by NativeBridge.error.collectAsStateWithLifecycle()
        LaunchedEffect(pendingLink, model.busy, status?.state) {
            val link = pendingLink ?: return@LaunchedEffect
            if (model.busy || status == null) return@LaunchedEffect
            pendingLink = null
            if (status?.state == "signed_out") model.connect(link)
        }
        LaunchedEffect(model.sso.authorizationUrl) {
            val url = model.sso.takeUrl() ?: return@LaunchedEffect
            try {
                startActivity(Intent(Intent.ACTION_VIEW, url.toUri()).addCategory(Intent.CATEGORY_BROWSABLE))
            } catch (_: ActivityNotFoundException) {
                NativeBridge.error.value = "BROWSER_UNAVAILABLE"
            }
        }
        val permission = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) {
            when (it.resultCode) {
                Activity.RESULT_OK -> startVpn()
                else -> NativeBridge.error.value = "VPN_PERMISSION"
            }
        }
        val prepare = {
            val consent = VpnService.prepare(this)
            if (consent == null) startVpn() else permission.launch(consent)
        }
        val notifications = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
            prepare()
        }

        Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            val current = status
            Column(
                Modifier.safeDrawingPadding().imePadding().fillMaxWidth().wrapContentWidth()
                    .widthIn(max = 560.dp).fillMaxWidth()
                    .verticalScroll(rememberScrollState()).padding(24.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp)
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                    Image(
                        painterResource(R.drawable.tern), null, Modifier.size(36.dp),
                        colorFilter = ColorFilter.tint(MaterialTheme.colorScheme.primary)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(stringResource(R.string.app_name), style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
                    if (current != null && current.state != "signed_out" && !current.locked) {
                        TextButton(onClick = {
                            model.signOut { if (current.running) disconnectVpn() }
                        }, enabled = !model.busy) {
                            val label = when (current.state) {
                                "password", "mfa_required", "sso" -> R.string.change_server
                                else -> R.string.sign_out
                            }
                            Text(stringResource(label))
                        }
                    }
                }
                if (model.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
                error?.let { Text(stringResource(message(it)), color = MaterialTheme.colorScheme.error) }
                if (current == null) return@Column
                if (current.state == "active") {
                    Home(current, model) {
                        NativeBridge.error.value = null
                        when {
                            current.running -> disconnectVpn()
                            Build.VERSION.SDK_INT >= 33 -> notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                            else -> prepare()
                        }
                    }
                    return@Column
                }
                SignIn(current, model, error)
            }
        }
    }
}
