package com.meshtern.android

import android.app.Application
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.Uri
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.core.graphics.createBitmap
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.caverock.androidsvg.SVG
import com.caverock.androidsvg.SVGParseException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.net.URLDecoder

internal data class ConnectionLink(val server: String, val grpc: String)

internal fun parseConnectionLink(value: String): ConnectionLink? {
    val uri = try {
        URI(value)
    } catch (_: URISyntaxException) {
        return null
    }
    if (uri.scheme != "meshtern" || uri.rawAuthority != "connect" || uri.rawPath != "" || uri.fragment != null) return null
    val params = mutableMapOf<String, String>()
    for (item in uri.rawQuery?.split('&') ?: return null) {
        val key = item.substringBefore('=')
        if (key !in setOf("server", "grpc") || key in params) return null
        params[key] = URLDecoder.decode(item.substringAfter('=', ""), "UTF-8")
    }
    val server = params["server"] ?: return null
    if (!server.startsWith("https://")) return null
    return ConnectionLink(server, params["grpc"].orEmpty())
}

internal class SsoForm {
    var authorizationUrl by mutableStateOf<String?>(null)
    var code by mutableStateOf("")
    var mfa by mutableStateOf("")
    val canSubmit get() = code.isNotBlank() && (mfa.isEmpty() || mfa.matches(Regex("[0-9]{6}")))

    fun takeUrl(): String? = authorizationUrl.also { authorizationUrl = null }

    fun clear() {
        authorizationUrl = null
        code = ""
        mfa = ""
    }
}

class MeshViewModel(application: Application) : AndroidViewModel(application) {
    var busy by mutableStateOf(false)
        private set
    var server by mutableStateOf("")
    var grpc by mutableStateOf("")
    var username by mutableStateOf("")
    var ca by mutableStateOf("")
        private set
    var captcha by mutableStateOf<Bitmap?>(null)
        private set
    var diagnostics by mutableStateOf<JSONObject?>(null)
    internal val sso = SsoForm()

    init {
        SVG.setInternalEntitiesEnabled(false)
        request(updateChallenge = true) { NativeBridge.initialize(application) }
    }

    private fun request(updateChallenge: Boolean = false, action: () -> Unit) {
        if (busy) return
        busy = true
        NativeBridge.error.value = null
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    try {
                        action()
                    } catch (error: BridgeFailure) {
                        NativeBridge.error.value = error.code
                        if (NativeBridge.status.value?.state in setOf("password", "mfa_required", "sso", "choose")) {
                            NativeBridge.refresh()
                        }
                    }
                    if (updateChallenge && NativeBridge.status.value?.captchaRequired == true) {
                        fetchImage()
                    }
                }
            } catch (error: BridgeFailure) {
                NativeBridge.error.value = error.code
            } catch (error: IOException) {
                NativeBridge.error.value = "INVALID_CA"
            } catch (error: SecurityException) {
                NativeBridge.error.value = "INVALID_CA"
            } catch (error: SVGParseException) {
                NativeBridge.error.value = "REQUEST_FAILED"
            } finally {
                busy = false
            }
        }
    }

    fun importCa(uri: Uri) = request {
        val resolver = getApplication<Application>().contentResolver
        val stream = resolver.openInputStream(uri) ?: throw IOException()
        val pem = stream.use { reader ->
            val buffer = ByteArray(16385)
            var length = 0
            while (length < buffer.size) {
                val count = reader.read(buffer, length, buffer.size - length)
                if (count == -1) break
                length += count
            }
            if (length == buffer.size) throw IOException()
            String(buffer, 0, length, Charsets.US_ASCII).trim()
        }
        if (!pem.startsWith("-----BEGIN CERTIFICATE-----") || !pem.endsWith("-----END CERTIFICATE-----")) {
            throw IOException()
        }
        ca = pem
    }

    fun connect(value: String) {
        val link = parseConnectionLink(value)
        if (link == null) {
            NativeBridge.error.value = "INVALID_URL"
            return
        }
        server = link.server
        grpc = link.grpc
        ca = ""
        bootstrap()
    }

    fun clearCa() { ca = "" }

    fun bootstrap() {
        val address = server.trim()
        val control = grpc.trim()
        request(updateChallenge = true) { NativeBridge.bootstrapStatus(address, control, ca) }
    }

    fun loadCaptcha() = request { fetchImage() }

    private fun fetchImage() {
        val svg = SVG.getFromString(NativeBridge.fetchCaptcha())
        val bitmap = createBitmap(540, 168)
        val canvas = Canvas(bitmap)
        canvas.scale(3f, 3f)
        svg.renderToCanvas(canvas)
        captcha = bitmap
    }

    fun login(password: String, answer: String) = request(updateChallenge = true) {
        captcha = null
        NativeBridge.login(username.trim(), password, answer)
    }

    fun loginMfa(code: String) = request(updateChallenge = true) { NativeBridge.loginMfa(code) }
    fun startSso() = request {
        sso.authorizationUrl = NativeBridge.startSso()
        captcha = null
    }

    fun finishSso() = request(updateChallenge = true) {
        val code = sso.code.trim()
        val mfa = sso.mfa
        sso.clear()
        NativeBridge.finishSso(code, mfa)
    }

    fun cancelSso() = request(updateChallenge = true) {
        sso.clear()
        NativeBridge.cancelSso()
    }

    fun enroll(id: String) = request { NativeBridge.enroll(id) }
    fun switchNetwork(id: String, shown: Status) = request {
        NativeBridge.switchNetwork(id, shown)
        diagnostics = null
    }
    fun selectExit(resource: String?) = request { NativeBridge.selectExit(resource) }
    fun refresh() = request { NativeBridge.refresh() }
    fun diagnose() = request { diagnostics = NativeBridge.diagnose() }
    fun signOut(onSuccess: () -> Unit) = request {
        NativeBridge.signOut()
        onSuccess()
        sso.clear()
        username = ""
        captcha = null
        diagnostics = null
    }
}
