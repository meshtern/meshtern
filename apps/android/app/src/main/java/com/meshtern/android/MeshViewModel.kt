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
                        if (NativeBridge.status.value?.state in setOf("password", "mfa_required", "choose")) {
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

    fun bootstrap() = request(updateChallenge = true) { NativeBridge.bootstrapStatus(server.trim(), grpc.trim(), ca) }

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
    fun enroll(id: String) = request { NativeBridge.enroll(id) }
    fun selectExit(resource: String?) = request { NativeBridge.selectExit(resource) }
    fun diagnose() = request { diagnostics = NativeBridge.diagnose() }
    fun signOut() = request {
        NativeBridge.signOut()
        username = ""
        captcha = null
        diagnostics = null
    }
}
